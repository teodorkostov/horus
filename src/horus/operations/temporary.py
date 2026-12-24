from __future__ import annotations

import os
import shutil
import signal
import stat
import tempfile
import threading
from pathlib import Path
from types import TracebackType

from horus.errors import SecurityError


def is_tmpfs(path: Path) -> bool:
    resolved = path.resolve(strict=True)
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise SecurityError("Cannot verify the temporary filesystem type") from error

    for line in lines:
        fields = line.split()
        try:
            separator = fields.index("-")
            mount_point = fields[4].replace("\\040", " ")
            filesystem = fields[separator + 1]
        except (ValueError, IndexError):
            continue
        if Path(mount_point) == resolved:
            return filesystem == "tmpfs"
    return False


class TemporaryWorkspace:
    def __init__(self, base_dir: Path = Path("/dev/shm"), require_tmpfs: bool = True) -> None:
        self.base_dir = base_dir
        self.require_tmpfs = require_tmpfs
        self.path: Path | None = None
        self._previous_handlers: dict[int, object] = {}

    def __enter__(self) -> TemporaryWorkspace:
        if self.path is not None:
            raise SecurityError("Temporary workspace is already active")
        if not self.base_dir.is_dir():
            raise SecurityError(f"Secure temporary storage is unavailable: {self.base_dir}")
        if self.require_tmpfs and not is_tmpfs(self.base_dir):
            raise SecurityError(f"Temporary storage is not backed by tmpfs: {self.base_dir}")
        self.path = Path(tempfile.mkdtemp(prefix="horus-", dir=self.base_dir))
        try:
            os.chmod(self.path, 0o700)
            if threading.current_thread() is threading.main_thread():
                for signum in (signal.SIGINT, signal.SIGTERM):
                    self._previous_handlers[signum] = signal.getsignal(signum)
                    signal.signal(signum, self._handle_termination)
        except BaseException:
            shutil.rmtree(self.path, ignore_errors=True)
            self.path = None
            self._restore_signal_handlers()
            raise
        return self

    @staticmethod
    def _handle_termination(signum: int, frame: object) -> None:
        raise KeyboardInterrupt(f"Interrupted by signal {signum}")

    def _restore_signal_handlers(self) -> None:
        for signum, handler in self._previous_handlers.items():
            signal.signal(signum, handler)
        self._previous_handlers.clear()

    def create_file(self, name: str, content: bytes) -> Path:
        if self.path is None:
            raise SecurityError("Temporary workspace is not active")
        if Path(name).name != name or name in {".", ".."}:
            raise SecurityError("Temporary filename must be a single path component")
        destination = self.path / name
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        if stat.S_IMODE(destination.stat().st_mode) != 0o600:
            raise SecurityError("Could not enforce temporary file permissions")
        return destination

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self._restore_signal_handlers()
        if self.path is not None:
            path = self.path
            self.path = None
            try:
                shutil.rmtree(path)
            except OSError as error:
                raise SecurityError(
                    f"Could not clean temporary workspace {path}: {error}"
                ) from error
