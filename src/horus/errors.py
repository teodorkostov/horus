class HorusError(Exception):
    """Base exception for expected Horus failures."""


class ManifestError(HorusError):
    """The project manifest is invalid or cannot be read."""


class SecurityError(HorusError):
    """A required security invariant could not be established."""


class ProcessError(HorusError):
    """An external command failed."""
