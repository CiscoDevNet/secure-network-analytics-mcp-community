# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# SPDX-License-Identifier: Apache-2.0

"""Expected failures must reach the MCP caller with their cause."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from mcp import Client

from sna_mcp import server
from tests.conftest import ISE_BASE, SNA_BASE, TENANT_ID, add_login

SECRET = "internal-db01.corp.example stack trace"
POLICIES = f"{ISE_BASE}/ers/config/ancpolicy"


def _call(name: str, arguments: dict | None = None) -> tuple[bool, str]:
    async def run() -> tuple[bool, str]:
        async with Client(server.mcp) as client:
            result = await client.call_tool(name, arguments or {})
            return result.is_error, result.content[0].text

    return asyncio.run(run())


@pytest.fixture
def unconfigured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "_client", None)
    monkeypatch.setattr(server, "_ise_client", None)


@pytest.mark.parametrize(
    ("tool", "variable"),
    [("sna_list_tenants", "SNA_HOST"), ("ise_anc_list_policies", "ISE_HOST")],
)
def test_missing_config_names_the_variable(unconfigured, tool, variable) -> None:
    is_error, text = _call(tool)
    assert is_error
    assert variable in text


def test_connection_test_reports_missing_config(unconfigured) -> None:
    is_error, text = _call("sna_test_connection")
    assert not is_error
    assert "SNA_HOST" in text


def test_api_error_reports_status_without_body(httpx_mock, wired_server) -> None:
    add_login(httpx_mock)
    httpx_mock.add_response(
        url=f"{SNA_BASE}/sw-reporting/v2/tenants/0/incidents?ipAddress=192.0.2.1",
        status_code=404,
        text=SECRET,
    )
    is_error, text = _call("sna_get_cta_incidents", {"ip_address": "192.0.2.1"})
    assert is_error
    assert "HTTP 404 Not Found" in text
    assert SECRET not in text


def test_network_error_names_the_failure(httpx_mock, wired_server) -> None:
    httpx_mock.add_exception(httpx.ConnectTimeout(SECRET))
    is_error, text = _call("sna_get_domain_info")
    assert is_error
    assert "SNA request failed: ConnectTimeout" in text
    assert SECRET not in text


def test_unexpected_error_stays_hidden(httpx_mock, wired_server) -> None:
    add_login(httpx_mock)
    httpx_mock.add_response(
        method="POST",
        url=f"{SNA_BASE}/sw-reporting/v2/tenants/{TENANT_ID}/flows/queries",
        json={"unexpected": "shape"},
    )
    is_error, text = _call("sna_query_flows")
    assert is_error
    assert text == "Error executing tool sna_query_flows"


@pytest.mark.parametrize(
    ("status", "expected"),
    [(401, "authentication failed (401)"), (500, "HTTP 500 Internal Server Error")],
)
def test_ise_http_failure(httpx_mock, wired_server, status, expected) -> None:
    httpx_mock.add_response(url=POLICIES, status_code=status, text=SECRET)
    is_error, text = _call("ise_anc_list_policies")
    assert is_error
    assert expected in text
    assert SECRET not in text


def test_sna_login_failure(httpx_mock, wired_server) -> None:
    httpx_mock.add_response(
        method="POST",
        url=f"{SNA_BASE}/token/v2/authenticate",
        status_code=401,
        text=SECRET,
    )
    is_error, text = _call("sna_get_domain_info")
    assert is_error
    assert "Authentication failed (HTTP 401)" in text
    assert SECRET not in text


@pytest.mark.parametrize("tool", ["sna_test_connection", "ise_anc_test_connection"])
def test_connection_tests_return_a_result(httpx_mock, wired_server, tool) -> None:
    httpx_mock.add_exception(httpx.ConnectError(SECRET))
    is_error, text = _call(tool)
    assert not is_error
    assert "ConnectError" in text
    assert SECRET not in text


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("ise_anc_create_policy", {"name": "Quarantine"}),
        ("ise_anc_quarantine", {"policy_name": "Quarantine"}),
        ("ise_anc_clear", {}),
    ],
)
def test_gated_tools_return_a_result(wired_server, tool, arguments) -> None:
    is_error, text = _call(tool, arguments)
    assert not is_error
    assert "ANC actions are disabled" in text


@pytest.mark.parametrize(
    ("tool", "arguments", "method", "path"),
    [
        ("ise_anc_create_policy", {"name": "Q"}, "POST", "/ers/config/ancpolicy"),
        (
            "ise_anc_quarantine",
            {"policy_name": "Q", "ip_address": "192.0.2.1"},
            "PUT",
            "/ers/config/ancendpoint/apply",
        ),
    ],
)
def test_ise_action_failure_hides_body(
    httpx_mock, monkeypatch, ise_actions_enabled, tool, arguments, method, path
) -> None:
    monkeypatch.setattr(server, "_ise_client", ise_actions_enabled)
    httpx_mock.add_response(
        method=method, url=f"{ISE_BASE}{path}", status_code=500, text=SECRET
    )
    is_error, text = _call(tool, arguments)
    assert not is_error
    assert "HTTP 500" in text
    assert SECRET not in text
