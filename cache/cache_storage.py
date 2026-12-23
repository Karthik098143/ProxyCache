"""Local filesystem storage for cached HTTP response payloads and Vary metadata."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional
import uuid


class CacheStorage:
    """Manages atomic reads, writes, and cleanup of cached response files."""

    def __init__(self, cache_dir: Path | str) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _object_path(self, cache_key: str) -> Path:
        return self.cache_dir / f"{cache_key}.bin"

    def _vary_path(self, cache_key: str) -> Path:
        return self.cache_dir / f"{cache_key}.vary.json"

    def write_object(
        self,
        cache_key: str,
        body: bytes,
        vary_snapshot: Optional[dict[str, str]] = None,
    ) -> Path:
        """Atomically write cached body bytes (and optional Vary header snapshot) to disk."""
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        target = self._object_path(cache_key)
        nonce = uuid.uuid4().hex
        tmp_path = self.cache_dir / f".{cache_key}.{os.getpid()}.{nonce}.tmp"
        try:
            with open(tmp_path, "wb") as f:
                f.write(body)
            os.replace(tmp_path, target)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

        vary_file = self._vary_path(cache_key)
        if vary_snapshot:
            vary_tmp = self.cache_dir / f".{cache_key}.{os.getpid()}.{nonce}.vary.tmp"
            try:
                with open(vary_tmp, "w", encoding="utf-8") as vf:
                    json.dump(vary_snapshot, vf)
                os.replace(vary_tmp, vary_file)
            except Exception:
                vary_tmp.unlink(missing_ok=True)
                raise
        elif vary_file.exists():
            vary_file.unlink(missing_ok=True)

        return target

    def read_object(self, file_path: str | Path) -> Optional[bytes]:
        path = Path(file_path)
        if not path.exists() or not path.is_file():
            return None
        try:
            return path.read_bytes()
        except OSError:
            return None

    def read_vary_snapshot(self, cache_key: str) -> Optional[dict[str, str]]:
        vary_file = self._vary_path(cache_key)
        if not vary_file.exists():
            return None
        try:
            return json.loads(vary_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def delete_file(self, file_path: str | Path, cache_key: Optional[str] = None) -> None:
        path = Path(file_path)
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        if cache_key:
            try:
                self._vary_path(cache_key).unlink(missing_ok=True)
            except OSError:
                pass

    def clear_all_files(self) -> int:
        deleted = 0
        if not self.cache_dir.exists():
            return 0
        for item in self.cache_dir.iterdir():
            if item.is_file() and item.name != ".gitkeep":
                try:
                    item.unlink()
                    deleted += 1
                except OSError:
                    pass
        return deleted

    def total_disk_usage_bytes(self) -> int:
        if not self.cache_dir.exists():
            return 0
        total = 0
        for item in self.cache_dir.iterdir():
            if item.is_file() and item.suffix == ".bin":
                try:
                    total += item.stat().st_size
                except OSError:
                    pass
        return total
