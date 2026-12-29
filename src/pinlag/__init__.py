"""Find AI-coding-agent GitHub Actions referenced at an advisory-covered version."""

from ._version import __version__
from .scan import Finding, scan_text

__all__ = ["Finding", "__version__", "scan_text"]
