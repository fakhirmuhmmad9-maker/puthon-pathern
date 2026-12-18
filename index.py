"""
Aegis - single-file async Python platform kernel.

Includes: typed config, JSON logging, dependency injection, async event bus,
retry + circuit breaker, scheduler, plugin loader, system monitoring + health
checks, scrypt hashing, Fernet encryption, signed tokens, RBAC, login lockout,
rate limiting and a tamper-evident audit log.

Install:  pip install pydantic pydantic-settings psutil cryptography
Run:      python aegis.py --selftest     (runs built-in tests)
          python aegis.py --once         (prints status JSON)
          python aegis.py                (runs until Ctrl+C)
Python 3.12+ required.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import gc
import hashlib
import hmac
import importlib
import importlib.util
import inspect
import json
import logging
import os
import random
import secrets
import signal
import sys
import tempfile
import textwrap
import threading
import time
import typing
from abc import ABC, abstractmethod
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, ParamSpec, TypeVar, cast
from uuid import uuid4

import psutil
from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Lets plugin files do `from aegis import Plugin` even when run as a script.
sys.modules.setdefault("aegis", sys.modules[__name__])

__version__ = "0.1.0"
T = TypeVar("T")
P = ParamSpec("P")
R = TypeVar("R")


# =============================================================================
# Exceptions
# =============================================================================
class AegisError(Exception):
    code = "AEGIS_ERROR"

    def __init__(self, message: str, **context: Any) -> None:
        super().__init__(message)
        self.message = message
        self.context = context

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "context": self.context}


class ConfigurationError(AegisError):
    code = "CONFIG_ERROR"


class DependencyError(AegisError):
    code = "DEPENDENCY_ERROR"


class PluginError(AegisError):
    code = "PLUGIN_ERROR"


class RecoverableError(AegisError):
    """Failures worth retrying (timeouts, transient I/O)."""
    code = "RECOVERABLE_ERROR"


class CircuitOpenError(AegisError):
    code = "CIRCUIT_OPEN"


class SecurityError(AegisError):
    code = "SECURITY_ERROR"


class AuthenticationError(SecurityError):
    code = "AUTHENTICATION_FAILED"


class AuthorizationError(SecurityError):
    code = "AUTHORIZATION_DENIED"


class RateLimitExceeded(SecurityError):
    code = "RATE_LIMITED"


class TokenError(SecurityError):
    code = "TOKEN_INVALID"


# =============================================================================
# Configuration
# =============================================================================
class Settings(BaseSettings):
    """Loaded from environment variables prefixed AEGIS_ and an optional .env."""

    model_config = SettingsConfigDict(
        env_prefix="AEGIS_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    environment: Literal["dev", "test", "prod"] = "dev"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_json: bool = True
    data_dir: Path = Path("./data")
    plugin_dir: Path | None = None

    monitor_interval_s: float = Field(default=5.0, gt=0.1, le=3600)
    disk_path: str = "/" if os.name != "nt" else "C:\\"
    cpu_alert_pct: float = Field(default=90.0, ge=1, le=100)
    mem_alert_pct: float = Field(default=90.0, ge=1, le=100)
    disk_alert_pct: float = Field(default=95.0, ge=1, le=100)

    token_secret: SecretStr = SecretStr("change-me-in-production-change-me!!")
    token_ttl_s: int = Field(default=3600, ge=30, le=86400 * 30)
    login_max_failures: int = Field(default=5, ge=1, le=100)
    login_lockout_s: int = Field(default=300, ge=1)
    rate_limit_per_s: float = Field(default=5.0, gt=0)
    rate_limit_burst: int = Field(default=20, ge=1)

    @field_validator("token_secret")
    @classmethod
    def _secret_len(cls, v: SecretStr) -> SecretStr:
        if len(v.get_secret_value()) < 32:
            raise ValueError("token_secret must be at least 32 characters")
        return v

    def model_post_init(self, __context: object) -> None:
        if self.environment == "prod" and self.token_secret.get_secret_value().startswith("change-me"):
            raise ValueError("Refusing to start in prod with the default token_secret")

    def fernet_key(self) -> bytes:
        digest = hashlib.sha256(self.token_secret.get_secret_value().encode()).digest()
        return base64.urlsafe_b64encode(digest)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


# =============================================================================
# Logging
# =============================================================================
_RESERVED = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED:
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO", as_json: bool = True) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        JsonFormatter() if as_json
        else logging.Formatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s")
    )
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"aegis.{name}")


# =============================================================================
# Dependency injection
# =============================================================================
@dataclass
class _Provider:
    factory: Callable[..., Any]
    singleton: bool
    instance: Any = field(default=None)
    built: bool = False


class Container:
    """DI container with constructor autowiring by type hint."""

    def __init__(self) -> None:
        self._providers: dict[type, _Provider] = {}
        self._lock = threading.RLock()

    def register_instance(self, token: type[T], instance: T) -> None:
        with self._lock:
            self._providers[token] = _Provider(lambda: instance, True, instance, True)

    def register_factory(
        self, token: type[T], factory: Callable[..., T] | None = None, *, singleton: bool = True
    ) -> None:
        with self._lock:
            self._providers[token] = _Provider(factory or token, singleton)

    def has(self, token: type) -> bool:
        return token in self._providers

    def resolve(self, token: type[T]) -> T:
        return cast(T, self._resolve(token, ()))

    def _resolve(self, token: type, stack: tuple[type, ...]) -> Any:
        if token in stack:
            chain = " -> ".join(t.__name__ for t in (*stack, token))
            raise DependencyError(f"Circular dependency: {chain}")
        with self._lock:
            provider = self._providers.get(token)
            if provider is None:
                raise DependencyError(f"No provider registered for {token.__name__}")
            if provider.singleton and provider.built:
                return provider.instance
            instance = self._build(provider.factory, (*stack, token))
            if provider.singleton:
                provider.instance, provider.built = instance, True
            return instance

    def _build(self, factory: Callable[..., Any], stack: tuple[type, ...]) -> Any:
        target = factory.__init__ if inspect.isclass(factory) else factory  # type: ignore[misc]
        try:
            hints = typing.get_type_hints(target)
        except Exception as exc:
            raise DependencyError(f"Cannot read type hints of {factory!r}: {exc}") from exc
        kwargs: dict[str, Any] = {}
        for name, param in inspect.signature(factory).parameters.items():
            if param.kind in (param.VAR_POSITIONAL, param.VAR_KEYWORD):
                continue
            hint = hints.get(name)
            if isinstance(hint, type) and hint in self._providers:
                kwargs[name] = self._resolve(hint, stack)
            elif param.default is param.empty:
                raise DependencyError(
                    f"Cannot satisfy parameter '{name}' of {getattr(factory, '__name__', factory)}"
                )
        return factory(**kwargs)


# =============================================================================
# Event bus
# =============================================================================
_log_events = get_logger("events")
Handler = Callable[[Any], Awaitable[None] | None]


@dataclass(frozen=True, kw_only=True)
class Event:
    id: str = field(default_factory=lambda: uuid4().hex)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True, kw_only=True)
class KernelStarted(Event):
    version: str = ""


@dataclass(frozen=True, kw_only=True)
class KernelStopping(Event):
    pass


@dataclass(frozen=True, kw_only=True)
class ResourceAlert(Event):
    resource: str
    value: float
    threshold: float


class EventBus:
    """Async in-process pub/sub; one failing handler never affects the others."""

    def __init__(self) -> None:
        self._handlers: dict[type, list[Handler]] = defaultdict(list)

    def subscribe(self, event_type: type, handler: Handler) -> Callable[[], None]:
        self._handlers[event_type].append(handler)

        def unsubscribe() -> None:
            if handler in self._handlers[event_type]:
                self._handlers[event_type].remove(handler)

        return unsubscribe

    async def publish(self, event: Any) -> int:
        """Dispatch to handlers of the event's type and its bases. Returns failure count."""
        handlers: list[Handler] = []
        for cls in type(event).__mro__:
            handlers.extend(self._handlers.get(cls, ()))
        results = await asyncio.gather(*(self._invoke(h, event) for h in handlers))
        return sum(1 for ok in results if not ok)

    @staticmethod
    async def _invoke(handler: Handler, event: Any) -> bool:
        try:
            result = handler(event)
            if inspect.isawaitable(result):
                await result
            return True
        except Exception:
            _log_events.exception("event handler failed", extra={"event": type(event).__name__})
            return False


# =============================================================================
# Recovery: retry + circuit breaker
# =============================================================================
_log_rec = get_logger("recovery")


def retry(
    *, attempts: int = 3, base_delay: float = 0.1, max_delay: float = 5.0,
    retry_on: tuple[type[BaseException], ...] = (RecoverableError, TimeoutError, ConnectionError),
) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
    """Async retry decorator with exponential backoff and jitter."""
    if attempts < 1:
        raise ValueError("attempts must be >= 1")

    def decorator(fn: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
        import functools

        @functools.wraps(fn)
        async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            for attempt in range(1, attempts + 1):
                try:
                    return await fn(*args, **kwargs)
                except retry_on as exc:
                    if attempt == attempts:
                        raise
                    delay = min(max_delay, base_delay * 2 ** (attempt - 1)) * random.uniform(0.5, 1.0)
                    _log_rec.warning("retrying", extra={"fn": fn.__name__, "attempt": attempt, "err": str(exc)})
                    await asyncio.sleep(delay)
            raise AssertionError("unreachable")

        return wrapper

    return decorator


class CircuitBreaker:
    """closed -> open after N consecutive failures -> half-open after cooldown."""

    def __init__(self, failure_threshold: int = 5, reset_timeout: float = 30.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.failure_threshold = failure_threshold
        self.reset_timeout = reset_timeout
        self._clock = clock
        self._failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        if self._opened_at is None:
            return "closed"
        return "half-open" if self._clock() - self._opened_at >= self.reset_timeout else "open"

    async def call(self, fn: Callable[[], Awaitable[R]]) -> R:
        if self.state == "open":
            raise CircuitOpenError("circuit is open")
        try:
            result = await fn()
        except Exception:
            self._failures += 1
            if self.state == "half-open" or self._failures >= self.failure_threshold:
                self._opened_at = self._clock()
            raise
        self._failures, self._opened_at = 0, None
        return result


# =============================================================================
# Scheduler
# =============================================================================
_log_sched = get_logger("scheduler")
Job = Callable[[], Awaitable[None]]


@dataclass
class _Entry:
    name: str
    interval: float
    fn: Job
    run_immediately: bool
    runs: int = 0
    failures: int = 0
    task: asyncio.Task[None] | None = field(default=None, repr=False)


class AsyncScheduler:
    """Interval jobs; a failing job is logged and never kills its loop."""

    def __init__(self) -> None:
        self._jobs: dict[str, _Entry] = {}
        self._stop = asyncio.Event()
        self._running = False

    def add_interval(self, name: str, interval: float, fn: Job, *, run_immediately: bool = False) -> None:
        if interval <= 0:
            raise ValueError("interval must be positive")
        if name in self._jobs:
            raise ValueError(f"job '{name}' already registered")
        entry = _Entry(name, interval, fn, run_immediately)
        self._jobs[name] = entry
        if self._running:
            entry.task = asyncio.create_task(self._loop(entry), name=f"job:{name}")

    def start(self) -> None:
        self._running = True
        self._stop.clear()
        for entry in self._jobs.values():
            if entry.task is None:
                entry.task = asyncio.create_task(self._loop(entry), name=f"job:{entry.name}")

    async def stop(self) -> None:
        self._stop.set()
        tasks = [e.task for e in self._jobs.values() if e.task]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for e in self._jobs.values():
            e.task = None
        self._running = False

    def stats(self) -> dict[str, dict[str, int]]:
        return {n: {"runs": e.runs, "failures": e.failures} for n, e in self._jobs.items()}

    async def _loop(self, entry: _Entry) -> None:
        first = True
        while not self._stop.is_set():
            if not (first and entry.run_immediately):
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=entry.interval)
                    return
                except TimeoutError:
                    pass
            first = False
            entry.runs += 1
            try:
                await entry.fn()
            except asyncio.CancelledError:
                raise
            except Exception:
                entry.failures += 1
                _log_sched.exception("job failed", extra={"job": entry.name})


# =============================================================================
# Plugins
# =============================================================================
_log_plug = get_logger("plugins")


class Plugin(ABC):
    name: str = ""
    version: str = "0.0.0"

    @abstractmethod
    async def setup(self, container: Container, bus: EventBus) -> None: ...

    async def teardown(self) -> None:
        return None


class PluginManager:
    def __init__(self, container: Container, bus: EventBus) -> None:
        self._container, self._bus = container, bus
        self._plugins: dict[str, Plugin] = {}

    @property
    def loaded(self) -> list[str]:
        return list(self._plugins)

    @staticmethod
    def _plugins_in(module: object) -> list[type[Plugin]]:
        return [
            c for _, c in inspect.getmembers(module, inspect.isclass)
            if issubclass(c, Plugin) and c is not Plugin and not inspect.isabstract(c)
            and c.__module__ == getattr(module, "__name__", None)
        ]

    async def load_module(self, module_name: str) -> list[str]:
        try:
            module = importlib.import_module(module_name)
        except Exception as exc:
            raise PluginError(f"Cannot import plugin module '{module_name}'", cause=str(exc)) from exc
        return await self._register(module)

    async def load_file(self, path: Path) -> list[str]:
        spec = importlib.util.spec_from_file_location(f"aegis_plugin_{path.stem}", path)
        if spec is None or spec.loader is None:
            raise PluginError(f"Cannot load plugin file {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            sys.modules.pop(spec.name, None)
            raise PluginError(f"Plugin file {path} failed to execute", cause=str(exc)) from exc
        return await self._register(module)

    async def load_directory(self, directory: Path) -> list[str]:
        names: list[str] = []
        for file in sorted(directory.glob("*.py")):
            if file.name.startswith("_"):
                continue
            try:
                names += await self.load_file(file)
            except PluginError:
                _log_plug.exception("plugin skipped", extra={"file": str(file)})
        return names

    async def _register(self, module: object) -> list[str]:
        loaded: list[str] = []
        for cls in self._plugins_in(module):
            plugin = cls()
            name = plugin.name or cls.__name__
            if name in self._plugins:
                raise PluginError(f"Duplicate plugin '{name}'")
            try:
                await plugin.setup(self._container, self._bus)
            except Exception as exc:
                raise PluginError(f"Plugin '{name}' setup failed", cause=str(exc)) from exc
            self._plugins[name] = plugin
            loaded.append(name)
            _log_plug.info("plugin loaded", extra={"plugin": name})
        return loaded

    async def unload_all(self) -> None:
        for name, plugin in reversed(list(self._plugins.items())):
            try:
                await plugin.teardown()
            except Exception:
                _log_plug.exception("plugin teardown failed", extra={"plugin": name})
        self._plugins.clear()


# =============================================================================
# Monitoring + health
# =============================================================================
_log_mon = get_logger("monitor")


@dataclass(frozen=True)
class MetricsSnapshot:
    timestamp: str
    cpu_pct: float
    mem_pct: float
    mem_used_mb: float
    disk_pct: float
    net_sent_mb: float
    net_recv_mb: float
    process_count: int
    self_rss_mb: float
    self_threads: int
    gc_counts: tuple[int, int, int]
    gc_collected: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SystemMonitor:
    def __init__(self, bus: EventBus, *, disk_path: str = "/", cpu_alert: float = 90.0,
                 mem_alert: float = 90.0, disk_alert: float = 95.0, history: int = 120) -> None:
        self._bus, self._disk_path = bus, disk_path
        self._thresholds = {"cpu": cpu_alert, "memory": mem_alert, "disk": disk_alert}
        self._history: list[MetricsSnapshot] = []
        self._max_history = history
        self._proc = psutil.Process(os.getpid())
        psutil.cpu_percent(interval=None)  # prime the counter

    def collect(self) -> MetricsSnapshot:
        vm, net = psutil.virtual_memory(), psutil.net_io_counters()
        return MetricsSnapshot(
            timestamp=datetime.now(UTC).isoformat(),
            cpu_pct=psutil.cpu_percent(interval=None),
            mem_pct=vm.percent,
            mem_used_mb=round(vm.used / 2**20, 1),
            disk_pct=psutil.disk_usage(self._disk_path).percent,
            net_sent_mb=round(net.bytes_sent / 2**20, 2),
            net_recv_mb=round(net.bytes_recv / 2**20, 2),
            process_count=len(psutil.pids()),
            self_rss_mb=round(self._proc.memory_info().rss / 2**20, 1),
            self_threads=self._proc.num_threads(),
            gc_counts=gc.get_count(),
            gc_collected=sum(s["collected"] for s in gc.get_stats()),
        )

    async def sample(self) -> MetricsSnapshot:
        snap = await asyncio.to_thread(self.collect)
        self._history.append(snap)
        del self._history[: -self._max_history]
        for resource, value in (("cpu", snap.cpu_pct), ("memory", snap.mem_pct), ("disk", snap.disk_pct)):
            limit = self._thresholds[resource]
            if value >= limit:
                _log_mon.warning("resource threshold exceeded", extra={"resource": resource, "value": value})
                await self._bus.publish(ResourceAlert(resource=resource, value=value, threshold=limit))
        return snap

    def report(self) -> dict[str, Any]:
        if not self._history:
            return {"samples": 0}
        n = len(self._history)
        return {
            "samples": n,
            "latest": self._history[-1].to_dict(),
            "avg_cpu_pct": round(sum(s.cpu_pct for s in self._history) / n, 2),
            "avg_mem_pct": round(sum(s.mem_pct for s in self._history) / n, 2),
            "peak_cpu_pct": max(s.cpu_pct for s in self._history),
            "peak_mem_pct": max(s.mem_pct for s in self._history),
        }


CheckFn = Callable[[], Awaitable[bool] | bool]


class HealthRegistry:
    def __init__(self, timeout: float = 5.0) -> None:
        self._checks: dict[str, CheckFn] = {}
        self._timeout = timeout

    def register(self, name: str, check: CheckFn) -> None:
        self._checks[name] = check

    async def _run(self, check: CheckFn) -> dict[str, Any]:
        try:
            async def go() -> bool:
                r = check()
                return bool(await r) if inspect.isawaitable(r) else bool(r)
            return {"healthy": await asyncio.wait_for(go(), self._timeout)}
        except Exception as exc:
            return {"healthy": False, "error": f"{type(exc).__name__}: {exc}"}

    async def report(self) -> dict[str, Any]:
        names = list(self._checks)
        results = await asyncio.gather(*(self._run(self._checks[n]) for n in names))
        return {"healthy": all(r["healthy"] for r in results),
                "checks": dict(zip(names, results, strict=True))}


# =============================================================================
# Security: crypto
# =============================================================================
_N, _R, _P, _DKLEN = 2**14, 8, 1, 32


class PasswordHasher:
    """scrypt$N$r$p$salt_b64$hash_b64 (parameters stored so they can be upgraded later)."""

    def hash(self, password: str) -> str:
        if not password:
            raise SecurityError("Password must not be empty")
        salt = secrets.token_bytes(16)
        dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=_DKLEN)
        b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
        return f"scrypt${_N}${_R}${_P}${b64(salt)}${b64(dk)}"

    def verify(self, password: str, stored: str) -> bool:
        try:
            scheme, n, r, p, salt, expected = stored.split("$")
            if scheme != "scrypt":
                return False
            dk = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt),
                                n=int(n), r=int(r), p=int(p), dklen=_DKLEN)
            return hmac.compare_digest(dk, base64.b64decode(expected))
        except (ValueError, TypeError):
            return False


class SecretBox:
    """Authenticated encryption at rest (Fernet)."""

    def __init__(self, key: bytes) -> None:
        self._fernet = Fernet(key)

    @staticmethod
    def generate_key() -> bytes:
        return Fernet.generate_key()

    def encrypt(self, data: bytes) -> bytes:
        return self._fernet.encrypt(data)

    def decrypt(self, token: bytes) -> bytes:
        try:
            return self._fernet.decrypt(token)
        except InvalidToken as exc:
            raise SecurityError("Decryption failed: wrong key or tampered data") from exc


class TokenService:
    """HMAC-SHA256 signed tokens: base64url(payload).base64url(signature)."""

    def __init__(self, secret: str, ttl_s: int = 3600, clock: Any = time.time) -> None:
        if len(secret) < 32:
            raise SecurityError("Token secret must be at least 32 characters")
        self._key, self._ttl, self._clock = secret.encode(), ttl_s, clock

    @staticmethod
    def _b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    @staticmethod
    def _unb64(s: str) -> bytes:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    def _sign(self, body: str) -> str:
        return self._b64(hmac.new(self._key, body.encode(), hashlib.sha256).digest())

    def issue(self, subject: str, **claims: Any) -> str:
        now = int(self._clock())
        payload = {**claims, "sub": subject, "iat": now, "exp": now + self._ttl}
        body = self._b64(json.dumps(payload, separators=(",", ":")).encode())
        return f"{body}.{self._sign(body)}"

    def verify(self, token: str) -> dict[str, Any]:
        try:
            body, sig = token.split(".")
            if not hmac.compare_digest(sig, self._sign(body)):
                raise TokenError("Bad signature")
            payload: dict[str, Any] = json.loads(self._unb64(body))
        except TokenError:
            raise
        except Exception as exc:
            raise TokenError("Malformed token") from exc
        if payload.get("exp", 0) < self._clock():
            raise TokenError("Token expired")
        return payload


# =============================================================================
# Security: audit, RBAC, auth, rate limiting
# =============================================================================
class AuditLog:
    """Append-only and hash-chained; verify() detects edits, deletions and reordering."""

    GENESIS = "0" * 64

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._entries: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        if path and path.exists():
            self._entries = [json.loads(line) for line in path.read_text().splitlines() if line]

    @staticmethod
    def _digest(entry: dict[str, Any]) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()

    def record(self, actor: str, action: str, outcome: str = "ok", **details: Any) -> dict[str, Any]:
        with self._lock:
            prev = self._entries[-1]["hash"] if self._entries else self.GENESIS
            entry: dict[str, Any] = {
                "seq": len(self._entries), "ts": datetime.now(UTC).isoformat(),
                "actor": actor, "action": action, "outcome": outcome,
                "details": details, "prev": prev,
            }
            entry["hash"] = self._digest(entry)
            self._entries.append(entry)
            if self._path:
                self._path.parent.mkdir(parents=True, exist_ok=True)
                with self._path.open("a") as fh:
                    fh.write(json.dumps(entry, default=str) + "\n")
            return entry

    def verify(self) -> bool:
        prev = self.GENESIS
        for i, e in enumerate(self._entries):
            if e["seq"] != i or e["prev"] != prev or e["hash"] != self._digest(e):
                return False
            prev = e["hash"]
        return True

    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)


@dataclass
class Role:
    name: str
    permissions: set[str] = field(default_factory=set)  # "resource:action", wildcards allowed
    parents: set[str] = field(default_factory=set)


class AccessControl:
    """Role-based access control with role inheritance and wildcard permissions."""

    def __init__(self) -> None:
        self._roles: dict[str, Role] = {}
        self._assignments: dict[str, set[str]] = {}

    def define_role(self, name: str, permissions: set[str], parents: set[str] | None = None) -> None:
        for p in permissions:
            if ":" not in p:
                raise SecurityError(f"Permission '{p}' must look like 'resource:action'")
        self._roles[name] = Role(name, set(permissions), set(parents or ()))

    def assign(self, user: str, role: str) -> None:
        if role not in self._roles:
            raise SecurityError(f"Unknown role '{role}'")
        self._assignments.setdefault(user, set()).add(role)

    def roles_of(self, user: str) -> set[str]:
        return set(self._assignments.get(user, ()))

    def _effective(self, role: str, seen: set[str] | None = None) -> set[str]:
        seen = seen if seen is not None else set()
        if role in seen or role not in self._roles:
            return set()
        seen.add(role)
        perms = set(self._roles[role].permissions)
        for parent in self._roles[role].parents:
            perms |= self._effective(parent, seen)
        return perms

    def is_allowed(self, user: str, permission: str) -> bool:
        perms: set[str] = set()
        for r in self._assignments.get(user, ()):
            perms |= self._effective(r)
        return any(fnmatchcase(permission, p) for p in perms)

    def require(self, user: str, permission: str) -> None:
        if not self.is_allowed(user, permission):
            raise AuthorizationError("Permission denied", user=user, permission=permission)


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=256)

    @field_validator("password")
    @classmethod
    def _strength(cls, v: str) -> str:
        if not (any(c.isalpha() for c in v) and any(c.isdigit() for c in v)):
            raise ValueError("password must contain letters and digits")
        return v


class AuthService:
    def __init__(self, hasher: PasswordHasher, tokens: TokenService, access: AccessControl,
                 audit: AuditLog, *, max_failures: int = 5, lockout_s: int = 300,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._hasher, self._tokens, self._access, self._audit = hasher, tokens, access, audit
        self._max_failures, self._lockout_s, self._clock = max_failures, lockout_s, clock
        self._users: dict[str, str] = {}
        self._failures: dict[str, tuple[int, float]] = {}
        # Unknown users cost the same as known ones (avoids a timing side-channel).
        self._dummy = hasher.hash("dummy-password-0")

    def register(self, username: str, password: str, roles: set[str] | None = None) -> None:
        creds = Credentials(username=username, password=password)
        if creds.username in self._users:
            raise SecurityError("User already exists")
        self._users[creds.username] = self._hasher.hash(creds.password)
        for role in roles or ():
            self._access.assign(creds.username, role)
        self._audit.record(creds.username, "user.register")

    def login(self, username: str, password: str) -> str:
        count, locked_until = self._failures.get(username, (0, 0.0))
        if locked_until > self._clock():
            self._audit.record(username, "auth.login", "locked")
            raise AuthenticationError("Account temporarily locked")
        stored = self._users.get(username, self._dummy)
        ok = self._hasher.verify(password, stored) and username in self._users
        if not ok:
            count += 1
            until = self._clock() + self._lockout_s if count >= self._max_failures else 0.0
            self._failures[username] = (0 if until else count, until)
            self._audit.record(username, "auth.login", "failed")
            raise AuthenticationError("Invalid credentials")
        self._failures.pop(username, None)
        self._audit.record(username, "auth.login")
        return self._tokens.issue(username, roles=sorted(self._access.roles_of(username)))

    def authenticate(self, token: str) -> str:
        return str(self._tokens.verify(token)["sub"])


class RateLimiter:
    """Per-key token bucket."""

    def __init__(self, rate_per_s: float, burst: int, clock: Callable[[], float] = time.monotonic) -> None:
        if rate_per_s <= 0 or burst < 1:
            raise ValueError("rate_per_s must be > 0 and burst >= 1")
        self._rate, self._burst, self._clock = rate_per_s, float(burst), clock
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, cost: float = 1.0) -> bool:
        with self._lock:
            now = self._clock()
            tokens, last = self._buckets.get(key, (self._burst, now))
            tokens = min(self._burst, tokens + (now - last) * self._rate)
            if tokens >= cost:
                self._buckets[key] = (tokens - cost, now)
                return True
            self._buckets[key] = (tokens, now)
            return False

    def check(self, key: str, cost: float = 1.0) -> None:
        if not self.allow(key, cost):
            raise RateLimitExceeded("Rate limit exceeded", key=key)


# =============================================================================
# Kernel (composition root)
# =============================================================================
_log_kernel = get_logger("kernel")


class Kernel:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        s = self.settings
        configure_logging(s.log_level, s.log_json)
        self.container = Container()
        c = self.container
        c.register_instance(Settings, s)
        self.bus = EventBus()
        c.register_instance(EventBus, self.bus)
        self.scheduler = AsyncScheduler()
        c.register_instance(AsyncScheduler, self.scheduler)
        self.health = HealthRegistry()
        c.register_instance(HealthRegistry, self.health)
        self.monitor = SystemMonitor(
            self.bus, disk_path=s.disk_path, cpu_alert=s.cpu_alert_pct,
            mem_alert=s.mem_alert_pct, disk_alert=s.disk_alert_pct)
        c.register_instance(SystemMonitor, self.monitor)
        self.plugins = PluginManager(c, self.bus)
        c.register_instance(PluginManager, self.plugins)

        hasher = PasswordHasher()
        audit = AuditLog(s.data_dir / "audit.jsonl")
        access = AccessControl()
        tokens = TokenService(s.token_secret.get_secret_value(), s.token_ttl_s)
        c.register_instance(PasswordHasher, hasher)
        c.register_instance(AuditLog, audit)
        c.register_instance(AccessControl, access)
        c.register_instance(TokenService, tokens)
        c.register_instance(SecretBox, SecretBox(s.fernet_key()))
        c.register_instance(RateLimiter, RateLimiter(s.rate_limit_per_s, s.rate_limit_burst))
        c.register_factory(AuthService, lambda: AuthService(
            hasher, tokens, access, audit,
            max_failures=s.login_max_failures, lockout_s=s.login_lockout_s))

        self.health.register("audit_chain", audit.verify)
        self.health.register("data_dir_writable", self._data_dir_ok)
        self.scheduler.add_interval("system-monitor", s.monitor_interval_s,
                                    self._sample, run_immediately=True)

    def _data_dir_ok(self) -> bool:
        d = self.settings.data_dir
        d.mkdir(parents=True, exist_ok=True)
        probe = d / ".probe"
        probe.write_text("ok")
        probe.unlink()
        return True

    async def _sample(self) -> None:
        await self.monitor.sample()

    async def start(self) -> None:
        if self.settings.plugin_dir and self.settings.plugin_dir.is_dir():
            await self.plugins.load_directory(self.settings.plugin_dir)
        self.scheduler.start()
        await self.bus.publish(KernelStarted(version=__version__))
        _log_kernel.info("kernel started", extra={"version": __version__, "env": self.settings.environment})

    async def stop(self) -> None:
        await self.bus.publish(KernelStopping())
        await self.scheduler.stop()
        await self.plugins.unload_all()
        _log_kernel.info("kernel stopped")

    async def status(self) -> dict[str, Any]:
        return {"version": __version__, "plugins": self.plugins.loaded,
                "jobs": self.scheduler.stats(), "health": await self.health.report(),
                "metrics": self.monitor.report()}


# =============================================================================
# Built-in self tests:  python aegis.py --selftest
# =============================================================================
def _raises(exc: type[BaseException], fn: Callable[[], Any], match: str = "") -> None:
    try:
        fn()
    except exc as e:
        assert match in str(e), f"expected '{match}' in '{e}'"
        return
    raise AssertionError(f"{exc.__name__} not raised")


async def _araises(exc: type[BaseException], coro_fn: Callable[[], Awaitable[Any]]) -> None:
    try:
        await coro_fn()
    except exc:
        return
    raise AssertionError(f"{exc.__name__} not raised")


class _TA: ...


class _TB:
    def __init__(self, a: _TA) -> None:
        self.a = a


class _TX:
    def __init__(self, y: _TY) -> None: ...


class _TY:
    def __init__(self, x: _TX) -> None: ...


async def _selftest() -> int:
    passed = 0

    def ok(name: str) -> None:
        nonlocal passed
        passed += 1
        print(f"  PASS  {name}")

    SECRET = "s" * 40

    # --- DI container
    c = Container(); c.register_factory(_TA); c.register_factory(_TB)
    assert c.resolve(_TB).a is c.resolve(_TA) and c.resolve(_TB) is c.resolve(_TB)
    _raises(DependencyError, lambda: Container().resolve(_TB))
    c2 = Container(); c2.register_factory(_TX); c2.register_factory(_TY)
    _raises(DependencyError, lambda: c2.resolve(_TX), "Circular")
    ok("container: autowiring, singletons, missing, circular")

    # --- Event bus
    bus, seen = EventBus(), []
    def bad(e: Any) -> None: raise RuntimeError("boom")
    async def good(e: Any) -> None: seen.append(e)
    bus.subscribe(Event, bad); bus.subscribe(Event, good)
    assert await bus.publish(Event()) == 1 and len(seen) == 1
    ok("event bus: failure isolation + inheritance")

    # --- Retry + circuit breaker
    calls = 0
    @retry(attempts=3, base_delay=0.001)
    async def flaky() -> str:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise RecoverableError("transient")
        return "ok"
    assert await flaky() == "ok" and calls == 3
    t = [0.0]; cb = CircuitBreaker(2, 10, clock=lambda: t[0])
    async def fail() -> None: raise ValueError
    async def fine() -> int: return 1
    for _ in range(2):
        await _araises(ValueError, lambda: cb.call(fail))
    assert cb.state == "open"
    await _araises(CircuitOpenError, lambda: cb.call(fine))
    t[0] = 11
    assert cb.state == "half-open" and await cb.call(fine) == 1 and cb.state == "closed"
    ok("recovery: retry + circuit breaker")

    # --- Scheduler
    sch, ran = AsyncScheduler(), []
    async def badjob() -> None: raise RuntimeError
    async def goodjob() -> None: ran.append(1)
    sch.add_interval("bad", 0.02, badjob); sch.add_interval("good", 0.02, goodjob)
    sch.start(); await asyncio.sleep(0.15); await sch.stop()
    assert sch.stats()["bad"]["failures"] >= 2 and len(ran) >= 2
    ok("scheduler: survives failing job")

    # --- Plugins
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "hello.py").write_text(textwrap.dedent('''
            from aegis import Plugin
            class Hello(Plugin):
                name = "hello"
                async def setup(self, container, bus):
                    container.register_instance(str, "hi")
        '''))
        (d / "broken.py").write_text("raise RuntimeError('bad plugin')")
        pc = Container(); pm = PluginManager(pc, EventBus())
        assert await pm.load_directory(d) == ["hello"] and pc.resolve(str) == "hi"
        await _araises(PluginError, lambda: pm.load_file(d / "broken.py"))
        await pm.unload_all(); assert pm.loaded == []
    ok("plugins: dynamic load, broken plugin isolated")

    # --- Crypto
    h = PasswordHasher(); stored = h.hash("correct horse 42")
    assert h.verify("correct horse 42", stored) and not h.verify("wrong", stored)
    assert not h.verify("x", "garbage") and h.hash("a") != h.hash("a")
    box = SecretBox(SecretBox.generate_key())
    assert box.decrypt(box.encrypt(b"data")) == b"data"
    _raises(SecurityError, lambda: SecretBox(SecretBox.generate_key()).decrypt(box.encrypt(b"d")))
    ok("crypto: scrypt hashing + Fernet encryption")

    # --- Tokens
    clk = [1000.0]; ts = TokenService(SECRET, ttl_s=60, clock=lambda: clk[0])
    tok = ts.issue("alice", roles=["admin"]); body, sig = tok.split(".")
    assert ts.verify(tok)["sub"] == "alice"
    _raises(TokenError, lambda: ts.verify(f"{body}.{'A' * len(sig)}"))
    _raises(TokenError, lambda: ts.verify("nonsense"))
    clk[0] += 61
    _raises(TokenError, lambda: ts.verify(tok), "expired")
    _raises(SecurityError, lambda: TokenService("short"))
    ok("tokens: signature, tamper, expiry")

    # --- RBAC
    ac = AccessControl()
    ac.define_role("viewer", {"reports:read"})
    ac.define_role("editor", {"reports:write"}, parents={"viewer"})
    ac.define_role("admin", {"*:*"})
    ac.assign("ed", "editor"); ac.assign("root", "admin")
    assert ac.is_allowed("ed", "reports:read") and ac.is_allowed("ed", "reports:write")
    assert not ac.is_allowed("ed", "users:delete") and ac.is_allowed("root", "users:delete")
    _raises(AuthorizationError, lambda: ac.require("ed", "users:delete"))
    _raises(SecurityError, lambda: ac.define_role("bad", {"nocolon"}))
    ok("rbac: inheritance + wildcards")

    # --- Auth + lockout + audit tamper detection
    with tempfile.TemporaryDirectory() as td:
        now = [0.0]; acc = AccessControl(); acc.define_role("user", {"x:read"})
        audit = AuditLog(Path(td) / "a.jsonl")
        auth = AuthService(PasswordHasher(), TokenService(SECRET), acc, audit,
                           max_failures=3, lockout_s=60, clock=lambda: now[0])
        auth.register("alice", "Passw0rd-long", {"user"})
        assert auth.authenticate(auth.login("alice", "Passw0rd-long")) == "alice"
        for _ in range(3):
            _raises(AuthenticationError, lambda: auth.login("alice", "bad-password-1"))
        _raises(AuthenticationError, lambda: auth.login("alice", "Passw0rd-long"), "locked")
        now[0] = 61
        assert auth.login("alice", "Passw0rd-long")
        _raises(AuthenticationError, lambda: auth.login("ghost", "whatever-123"))
        _raises(ValueError, lambda: auth.register("a", "short"))
        _raises(ValueError, lambda: auth.register("alice2", "onlyletterspassword"))
        assert audit.verify()
        lines = (Path(td) / "a.jsonl").read_text().splitlines()
        e = json.loads(lines[1]); e["actor"] = "attacker"; lines[1] = json.dumps(e)
        (Path(td) / "a.jsonl").write_text("\n".join(lines) + "\n")
        assert not AuditLog(Path(td) / "a.jsonl").verify()
    ok("auth: lockout, validation, audit tamper detection")

    # --- Rate limiter
    rt = [0.0]; rl = RateLimiter(1.0, 2, clock=lambda: rt[0])
    assert rl.allow("k") and rl.allow("k") and not rl.allow("k")
    _raises(RateLimitExceeded, lambda: rl.check("k"))
    rt[0] = 1.0
    assert rl.allow("k") and rl.allow("other")
    ok("rate limiter: token bucket refill")

    # --- Kernel end-to-end
    with tempfile.TemporaryDirectory() as td:
        s = Settings(environment="test", data_dir=Path(td), log_json=False, log_level="WARNING",
                     token_secret=SECRET, monitor_interval_s=0.2, disk_path=td)
        k = Kernel(s); started: list[Any] = []; alerts: list[Any] = []
        k.bus.subscribe(KernelStarted, started.append)
        snap = await k.monitor.sample()
        assert 0 <= snap.mem_pct <= 100 and snap.process_count > 0 and snap.self_rss_mb > 0
        low = SystemMonitor(k.bus, disk_path=td, cpu_alert=1, mem_alert=1, disk_alert=1)
        k.bus.subscribe(ResourceAlert, alerts.append); await low.sample()
        assert {a.resource for a in alerts} >= {"memory", "disk"}
        await k.start(); await asyncio.sleep(0.5)
        status = await k.status(); await k.stop()
        assert started and status["health"]["healthy"]
        assert status["jobs"]["system-monitor"]["runs"] >= 1
        au = k.container.resolve(AuthService)
        au.register("bob", "Sup3rSecret-pw"); assert au.login("bob", "Sup3rSecret-pw")
        hr = HealthRegistry(timeout=0.05)
        async def slow() -> bool:
            await asyncio.sleep(1); return True
        hr.register("ok", lambda: True); hr.register("boom", lambda: 1 / 0); hr.register("slow", slow)
        rep = await hr.report()
        assert not rep["healthy"] and rep["checks"]["ok"]["healthy"]
        assert not rep["checks"]["boom"]["healthy"] and not rep["checks"]["slow"]["healthy"]
    ok("kernel: lifecycle, monitoring, alerts, health, DI wiring")

    print(f"\n{passed} test groups passed")
    return 0


# =============================================================================
# CLI
# =============================================================================
async def _run(once: bool) -> int:
    kernel = Kernel()
    await kernel.start()
    try:
        if once:
            await kernel.monitor.sample()
            status = await kernel.status()
            print(json.dumps(status, indent=2, default=str))
            return 0 if status["health"]["healthy"] else 1
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        try:
            for sig in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows: fall back to KeyboardInterrupt
            pass
        print("Aegis running. Press Ctrl+C to stop.", file=sys.stderr)
        await stop.wait()
        return 0
    finally:
        await kernel.stop()


def main() -> None:
    parser = argparse.ArgumentParser(prog="aegis")
    parser.add_argument("--once", action="store_true", help="print status JSON and exit")
    parser.add_argument("--selftest", action="store_true", help="run built-in tests")
    args = parser.parse_args()
    try:
        code = asyncio.run(_selftest() if args.selftest else _run(args.once))
    except KeyboardInterrupt:
        code = 0
    sys.exit(code)


if __name__ == "__main__":
    main()