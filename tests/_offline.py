"""Make tests offline: stub DNS resolution used by the SSRF guard.

Import and call ``install()`` from a test module's ``setUpModule``; call
``uninstall()`` from ``tearDownModule``. Literal IP addresses still bypass the
stub because ``_resolve_host_ips`` parses them first.
"""

from __future__ import annotations

import socket
from typing import Optional

from unittest import mock

_PUBLIC_IP = "93.184.216.34"
_patcher: Optional[mock._patch] = None


def _fake_getaddrinfo(host, port, *args, **kwargs):
    return [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            (_PUBLIC_IP, 0),
        )
    ]


def install() -> None:
    global _patcher
    if _patcher is None:
        _patcher = mock.patch.object(socket, "getaddrinfo", _fake_getaddrinfo)
        _patcher.start()


def uninstall() -> None:
    global _patcher
    if _patcher is not None:
        _patcher.stop()
        _patcher = None
