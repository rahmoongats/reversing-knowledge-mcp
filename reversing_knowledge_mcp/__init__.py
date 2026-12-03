"""reversing-knowledge-mcp package."""

from .server import __version__

__all__ = ["__version__", "main"]


def main() -> None:  # convenience re-export
    from .server import main as _main

    _main()
