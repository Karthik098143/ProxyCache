"""Centralized logging configuration for ProxyCache."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


def setup_logging(log_dir: Path, log_level: str = "INFO") -> logging.Logger:
    """Configure rotating file and console loggers for ProxyCache."""
    log_dir.mkdir(parents=True, exist_ok=True)
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    root_logger = logging.getLogger("proxycache")
    root_logger.setLevel(numeric_level)
    root_logger.propagate = False

    # Clear existing handlers when reconfiguring
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler()
    console_handler.setLevel(numeric_level)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)

    app_file_handler = RotatingFileHandler(
        log_dir / "proxycache.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    app_file_handler.setLevel(numeric_level)
    app_file_handler.setFormatter(formatter)
    root_logger.addHandler(app_file_handler)

    security_logger = logging.getLogger("proxycache.security")
    security_logger.setLevel(numeric_level)
    security_handler = RotatingFileHandler(
        log_dir / "security.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    security_handler.setLevel(numeric_level)
    security_handler.setFormatter(formatter)
    for existing in list(security_logger.handlers):
        security_logger.removeHandler(existing)
        existing.close()
    security_logger.addHandler(security_handler)

    return root_logger
