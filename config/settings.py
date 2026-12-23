"""Configuration management for ProxyCache."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    def load_dotenv(*_args: Any, **_kwargs: Any) -> bool:
        return False


BASE_DIR = Path(__file__).resolve().parent.parent


def _parse_bool(value: str | bool | None, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _parse_int_list(value: str | list[int] | None, default: list[int]) -> list[int]:
    if value is None:
        return list(default)
    if isinstance(value, list):
        return [int(v) for v in value]
    items = [item.strip() for item in str(value).split(",") if item.strip()]
    return [int(item) for item in items] if items else list(default)


def _parse_str_list(value: str | list[str] | None, default: list[str]) -> list[str]:
    if value is None:
        return list(default)
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    items = [item.strip() for item in str(value).split(",") if item.strip()]
    return items if items else list(default)


def _resolve_path(raw: str | Path, base_dir: Path) -> Path:
    path = Path(raw)
    if not path.is_absolute():
        path = base_dir / path
    return path


@dataclass
class ProxySettings:
    """Strongly-typed runtime settings for ProxyCache."""

    base_dir: Path = field(default_factory=lambda: BASE_DIR)
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8080
    max_concurrent_connections: int = 200
    connection_timeout: float = 15.0
    tunnel_idle_timeout: float = 60.0
    max_request_header_size: int = 65536
    max_request_body_size: int = 10 * 1024 * 1024

    cache_dir: Path = field(default_factory=lambda: BASE_DIR / "data" / "cache")
    max_cache_size_mb: int = 256
    default_cache_ttl: int = 300
    max_cache_object_size_mb: int = 25

    enable_domain_filtering: bool = True
    enable_rate_limiting: bool = True
    rate_limit_rpm: int = 240
    rate_limit_burst: int = 60
    enable_stale_while_revalidate: bool = True
    allow_private_ips: bool = False
    allow_localhost: bool = False
    allowed_client_networks: list[str] = field(
        default_factory=lambda: ["127.0.0.0/8", "::1/128"]
    )
    allowed_ports: list[int] = field(default_factory=lambda: [80, 443, 8080, 8443])

    db_path: Path = field(default_factory=lambda: BASE_DIR / "data" / "proxycache.db")
    log_dir: Path = field(default_factory=lambda: BASE_DIR / "data" / "logs")
    log_level: str = "INFO"
    status_file: Path = field(
        default_factory=lambda: BASE_DIR / "data" / "proxy_status.json"
    )

    @property
    def max_cache_size_bytes(self) -> int:
        return self.max_cache_size_mb * 1024 * 1024

    @property
    def max_cache_object_size_bytes(self) -> int:
        return self.max_cache_object_size_mb * 1024 * 1024

    def ensure_directories(self) -> None:
        """Create required runtime directories automatically."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.status_file.parent.mkdir(parents=True, exist_ok=True)

    def validate(self) -> None:
        """Validate configuration values and reject unsafe settings."""
        if not self.proxy_host or self.proxy_host.strip() == "":
            raise ValueError("proxy_host must not be empty.")
        if not (1 <= int(self.proxy_port) <= 65535):
            raise ValueError("proxy_port must be between 1 and 65535.")
        if self.max_concurrent_connections < 1 or self.max_concurrent_connections > 5000:
            raise ValueError("max_concurrent_connections must be between 1 and 5000.")
        if self.connection_timeout <= 0 or self.connection_timeout > 300:
            raise ValueError("connection_timeout must be between 0.1 and 300 seconds.")
        if self.tunnel_idle_timeout <= 0 or self.tunnel_idle_timeout > 3600:
            raise ValueError("tunnel_idle_timeout must be between 1 and 3600 seconds.")
        if self.max_cache_size_mb < 1 or self.max_cache_size_mb > 102400:
            raise ValueError("max_cache_size_mb must be between 1 and 102400 MB.")
        if self.default_cache_ttl < 0 or self.default_cache_ttl > 31536000:
            raise ValueError("default_cache_ttl must be between 0 and 31536000 seconds.")
        if self.max_cache_object_size_mb < 1 or self.max_cache_object_size_mb > self.max_cache_size_mb:
            raise ValueError("max_cache_object_size_mb must be >= 1 and <= max_cache_size_mb.")
        if self.rate_limit_rpm < 1 or self.rate_limit_rpm > 100000:
            raise ValueError("rate_limit_rpm must be between 1 and 100000.")
        if self.rate_limit_burst < 1 or self.rate_limit_burst > 10000:
            raise ValueError("rate_limit_burst must be between 1 and 10000.")
        if self.log_level.upper() not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("log_level must be DEBUG, INFO, WARNING, ERROR, or CRITICAL.")
        for net in self.allowed_client_networks:
            ipaddress.ip_network(net, strict=False)
        for port in self.allowed_ports:
            if not (1 <= int(port) <= 65535):
                raise ValueError(f"Invalid allowed port: {port}")

    def to_db_dict(self) -> dict[str, str]:
        """Serialize configurable settings for persistence in SQLite."""
        return {
            "proxy_host": self.proxy_host,
            "proxy_port": str(self.proxy_port),
            "max_concurrent_connections": str(self.max_concurrent_connections),
            "connection_timeout": str(self.connection_timeout),
            "tunnel_idle_timeout": str(self.tunnel_idle_timeout),
            "max_cache_size_mb": str(self.max_cache_size_mb),
            "default_cache_ttl": str(self.default_cache_ttl),
            "max_cache_object_size_mb": str(self.max_cache_object_size_mb),
            "enable_domain_filtering": str(self.enable_domain_filtering).lower(),
            "enable_rate_limiting": str(self.enable_rate_limiting).lower(),
            "rate_limit_rpm": str(self.rate_limit_rpm),
            "rate_limit_burst": str(self.rate_limit_burst),
            "enable_stale_while_revalidate": str(self.enable_stale_while_revalidate).lower(),
            "log_level": self.log_level.upper(),
        }


def load_settings(
    env_file: Path | None = None,
    db_overrides: dict[str, str] | None = None,
    ensure_dirs: bool = True,
) -> ProxySettings:
    """Load ProxySettings from .env, environment variables, and optional DB overrides."""
    dotenv_path = env_file or (BASE_DIR / ".env")
    if dotenv_path.exists():
        load_dotenv(dotenv_path=dotenv_path, override=False)

    settings = ProxySettings(
        base_dir=BASE_DIR,
        proxy_host=os.getenv("PROXY_HOST", "127.0.0.1").strip(),
        proxy_port=int(os.getenv("PROXY_PORT", "8080")),
        max_concurrent_connections=int(os.getenv("MAX_CONCURRENT_CONNECTIONS", "200")),
        connection_timeout=float(os.getenv("CONNECTION_TIMEOUT", "15.0")),
        tunnel_idle_timeout=float(os.getenv("TUNNEL_IDLE_TIMEOUT", "60.0")),
        max_request_header_size=int(os.getenv("MAX_REQUEST_HEADER_SIZE", "65536")),
        max_request_body_size=int(os.getenv("MAX_REQUEST_BODY_SIZE", str(10 * 1024 * 1024))),
        cache_dir=_resolve_path(os.getenv("CACHE_DIR", "data/cache"), BASE_DIR),
        max_cache_size_mb=int(os.getenv("MAX_CACHE_SIZE_MB", "256")),
        default_cache_ttl=int(os.getenv("DEFAULT_CACHE_TTL", "300")),
        max_cache_object_size_mb=int(os.getenv("MAX_CACHE_OBJECT_SIZE_MB", "25")),
        enable_domain_filtering=_parse_bool(os.getenv("ENABLE_DOMAIN_FILTERING"), True),
        enable_rate_limiting=_parse_bool(os.getenv("ENABLE_RATE_LIMITING"), True),
        rate_limit_rpm=int(os.getenv("RATE_LIMIT_RPM", "240")),
        rate_limit_burst=int(os.getenv("RATE_LIMIT_BURST", "60")),
        enable_stale_while_revalidate=_parse_bool(os.getenv("ENABLE_STALE_WHILE_REVALIDATE"), True),
        allow_private_ips=_parse_bool(os.getenv("ALLOW_PRIVATE_IPS"), False),
        allow_localhost=_parse_bool(os.getenv("ALLOW_LOCALHOST"), False),
        allowed_client_networks=_parse_str_list(
            os.getenv("ALLOWED_CLIENT_NETWORKS"), ["127.0.0.0/8", "::1/128"]
        ),
        allowed_ports=_parse_int_list(
            os.getenv("ALLOWED_PORTS"), [80, 443, 8080, 8443]
        ),
        db_path=_resolve_path(os.getenv("DB_PATH", "data/proxycache.db"), BASE_DIR),
        log_dir=_resolve_path(os.getenv("LOG_DIR", "data/logs"), BASE_DIR),
        log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
        status_file=_resolve_path(
            os.getenv("STATUS_FILE", "data/proxy_status.json"), BASE_DIR
        ),
    )

    if db_overrides:
        if "proxy_host" in db_overrides:
            settings.proxy_host = db_overrides["proxy_host"].strip()
        if "proxy_port" in db_overrides:
            settings.proxy_port = int(db_overrides["proxy_port"])
        if "max_concurrent_connections" in db_overrides:
            settings.max_concurrent_connections = int(db_overrides["max_concurrent_connections"])
        if "connection_timeout" in db_overrides:
            settings.connection_timeout = float(db_overrides["connection_timeout"])
        if "tunnel_idle_timeout" in db_overrides:
            settings.tunnel_idle_timeout = float(db_overrides["tunnel_idle_timeout"])
        if "max_cache_size_mb" in db_overrides:
            settings.max_cache_size_mb = int(db_overrides["max_cache_size_mb"])
        if "default_cache_ttl" in db_overrides:
            settings.default_cache_ttl = int(db_overrides["default_cache_ttl"])
        if "max_cache_object_size_mb" in db_overrides:
            settings.max_cache_object_size_mb = int(db_overrides["max_cache_object_size_mb"])
        if "enable_domain_filtering" in db_overrides:
            settings.enable_domain_filtering = _parse_bool(
                db_overrides["enable_domain_filtering"], True
            )
        if "enable_rate_limiting" in db_overrides:
            settings.enable_rate_limiting = _parse_bool(
                db_overrides["enable_rate_limiting"], True
            )
        if "rate_limit_rpm" in db_overrides:
            settings.rate_limit_rpm = int(db_overrides["rate_limit_rpm"])
        if "rate_limit_burst" in db_overrides:
            settings.rate_limit_burst = int(db_overrides["rate_limit_burst"])
        if "enable_stale_while_revalidate" in db_overrides:
            settings.enable_stale_while_revalidate = _parse_bool(
                db_overrides["enable_stale_while_revalidate"], True
            )
        if "log_level" in db_overrides:
            settings.log_level = db_overrides["log_level"].strip().upper()

    settings.validate()
    if ensure_dirs:
        settings.ensure_directories()
    return settings
