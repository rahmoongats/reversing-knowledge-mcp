"""Compatibility shim: delegate to the ``reversing_knowledge_mcp`` package."""

import sys

from reversing_knowledge_mcp import server as _impl

if __name__ == "__main__":
    _impl.main()
else:
    sys.modules[__name__] = _impl
