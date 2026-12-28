# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Build error text that is safe to show to an MCP caller.

Response bodies and transport error messages can carry internal details, so
only the HTTP status or the exception class name is reported.
"""

from __future__ import annotations

from http import HTTPStatus


def describe_status(status_code: int) -> str:
    """Return e.g. ``HTTP 404 Not Found``, ignoring the server's own wording."""
    try:
        return f"HTTP {status_code} {HTTPStatus(status_code).phrase}"
    except ValueError:
        return f"HTTP {status_code}"
