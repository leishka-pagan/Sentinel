"""
tests/test_request_boundary.py

Tests for the central HTTP method boundary and the two agent write paths it
closes. These prove — without any network access — that:

  * GET / HEAD / OPTIONS are allowed.
  * PUT / PATCH / DELETE are blocked BEFORE the HTTP transport is invoked.
  * POST fails closed unless a narrowly-named capability is supplied, and a
    capability can never unlock a state-changing method.
  * probe_agent._check_dangerous_methods only ever sends OPTIONS and reports
    dangerous methods as advertised-but-unexecuted.
  * auth_scan_agent performs no mass-assignment check and issues no state change
    (the check was removed outright, not replaced).
  * The role-changing payload is absent from executable code.

All network transports are monkeypatched; no test contacts a real target and no
credentials are required.
"""

import os
import types
import pytest
from unittest.mock import MagicMock

from sentinel.core import evidence
from sentinel.core.evidence import (
    safe_request,
    enforce_method_boundary,
    SAFE_METHODS,
    POST_CAPABILITIES,
)
from sentinel.core.validator import HardStop
from sentinel.core.models import ScanMode, ScanSession
from sentinel.agents import probe_agent, auth_scan_agent


LAB_URL = "http://localhost:3000/api/users"


@pytest.fixture
def transport_recorder(monkeypatch):
    """Record every call that reaches requests.request; return a dummy 200."""
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return types.SimpleNamespace(status_code=200, headers={}, ok=True)

    monkeypatch.setattr(evidence._requests, "request", fake_request)
    return calls


def _probe_session():
    return ScanSession(target="http://localhost:3000", mode=ScanMode.PROBE, approved=True)


# ── Safe methods are allowed (tests 1–3) ──────────────────────────────────────

@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_safe_methods_allowed(method, transport_recorder):
    resp = safe_request(method, LAB_URL)
    assert resp.status_code == 200
    assert len(transport_recorder) == 1
    # The normalized, validated method is what reached the transport.
    assert transport_recorder[0][0] == method


def test_safe_methods_constant_is_exactly_get_head_options():
    assert SAFE_METHODS == frozenset({"GET", "HEAD", "OPTIONS"})


# ── State-changing methods are blocked before transport (tests 4–6) ───────────

@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_state_changing_methods_blocked_before_transport(method, transport_recorder):
    with pytest.raises(HardStop):
        safe_request(method, LAB_URL)
    # The HTTP transport was never invoked — blocked before any network I/O.
    assert transport_recorder == []


@pytest.mark.parametrize("method", ["put", " delete ", "Patch"])
def test_blocked_methods_are_normalized_then_blocked(method, transport_recorder):
    # Lower-case / whitespaced variants normalize and are still blocked.
    with pytest.raises(HardStop):
        safe_request(method, LAB_URL)
    assert transport_recorder == []


def test_unknown_method_fails_closed(transport_recorder):
    with pytest.raises(HardStop):
        safe_request("TRACE", LAB_URL)
    assert transport_recorder == []


# ── An "http_probe" action label cannot bypass the gate (test 7) ──────────────

def test_http_probe_label_cannot_bypass(transport_recorder):
    # Agents authorize as the generic action "http_probe" in validate_action,
    # but that label never reaches safe_request. Even smuggled in as a bogus
    # capability it cannot unlock a state-changing method or an uncredentialed
    # POST — the method gate is independent of any action label.
    with pytest.raises(HardStop):
        safe_request("PUT", LAB_URL, capability="http_probe")
    with pytest.raises(HardStop):
        safe_request("POST", LAB_URL, capability="http_probe", json={"x": 1})
    assert transport_recorder == []


# ── POST fail-closed + capability rules ───────────────────────────────────────

def test_post_blocked_without_capability(transport_recorder):
    with pytest.raises(HardStop):
        safe_request("POST", LAB_URL, json={"a": 1})
    assert transport_recorder == []


@pytest.mark.parametrize("cap", sorted(POST_CAPABILITIES))
def test_post_allowed_only_with_approved_capability(cap, transport_recorder):
    resp = safe_request("POST", LAB_URL, capability=cap, json={"a": 1})
    assert resp.status_code == 200
    assert len(transport_recorder) == 1
    assert transport_recorder[0][0] == "POST"


def test_post_unknown_capability_fails_closed(transport_recorder):
    with pytest.raises(HardStop):
        safe_request("POST", LAB_URL, capability="totally_made_up", json={"a": 1})
    assert transport_recorder == []


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("cap", sorted(POST_CAPABILITIES))
def test_capability_cannot_unlock_state_change(method, cap, transport_recorder):
    # A POST capability must NEVER authorize PUT/PATCH/DELETE.
    with pytest.raises(HardStop):
        safe_request(method, LAB_URL, capability=cap)
    assert transport_recorder == []


def test_enforce_method_boundary_returns_normalized_method():
    assert enforce_method_boundary("get", LAB_URL) == "GET"
    assert enforce_method_boundary(" options ", LAB_URL) == "OPTIONS"


# ── Second chokepoint (probe_with_evidence) honors the same gate ──────────────

@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_probe_with_evidence_blocks_state_change(method, monkeypatch):
    called = []
    for verb in ("get", "post", "put", "patch", "delete", "options", "head", "request"):
        monkeypatch.setattr(
            evidence._requests, verb,
            lambda *a, **k: called.append(a) or types.SimpleNamespace(status_code=200),
        )
    with pytest.raises(HardStop):
        evidence.probe_with_evidence(LAB_URL, method=method)
    assert called == []


# ── probe_agent._check_dangerous_methods: OPTIONS only (tests 8–9) ────────────

def test_check_dangerous_methods_sends_options_only(monkeypatch):
    recorded_methods = []

    def fake_safe_request(method, url, **kwargs):
        recorded_methods.append(method)
        return types.SimpleNamespace(
            status_code=200,
            headers={"Allow": "GET, POST, PUT, DELETE, PATCH, OPTIONS"},
        )

    monkeypatch.setattr(probe_agent, "safe_request", fake_safe_request)
    findings = probe_agent._check_dangerous_methods("http://localhost:3000", _probe_session())

    # Only OPTIONS ever left the agent — no DELETE/PUT/PATCH was sent.
    assert set(recorded_methods) == {"OPTIONS"}
    for dangerous in ("PUT", "PATCH", "DELETE"):
        assert dangerous not in recorded_methods


def test_advertised_dangerous_methods_reported_unexecuted(monkeypatch):
    def fake_safe_request(method, url, **kwargs):
        return types.SimpleNamespace(
            status_code=200,
            headers={"Allow": "GET, PUT, DELETE, PATCH"},
        )

    monkeypatch.setattr(probe_agent, "safe_request", fake_safe_request)
    findings = probe_agent._check_dangerous_methods("http://localhost:3000", _probe_session())

    assert findings, "expected an advertised-methods finding"
    f = findings[0]
    assert "Advertised" in f.title
    assert f.severity.value == "LOW"
    assert f.metadata.get("executed") is False
    assert f.metadata.get("evidence_state") == "advertised_not_executed"
    assert "not executed" in f.description.lower()


# ── auth_scan_agent: the mass-assignment check was removed entirely (test 10) ─

def test_auth_scan_has_no_mass_assignment_check_or_state_change():
    # The check was removed outright — not replaced with a passive finding.
    # It cannot be imported, referenced, or executed.
    assert not hasattr(auth_scan_agent, "_check_mass_assignment")

    # At the source level auth_scan_agent contains no mass-assignment check, no
    # mass-assignment language (any casing), no role-changing payload, and no
    # authenticated state-changing verb.
    src = open(auth_scan_agent.__file__, "r", encoding="utf-8").read()
    src_lower = src.lower()
    assert "_check_mass_assignment" not in src
    assert "mass assignment" not in src_lower
    assert "mass-assignment" not in src_lower
    assert "mass_assignment" not in src_lower
    for tok in ('"role": "admin"', '"role":"admin"',
                "_session.put(", "_session.patch(", "_session.delete("):
        assert tok not in src, f"auth_scan_agent still contains {tok!r}"


# ── The role-changing payload is absent from executable code (test 11) ────────

def test_role_changing_payload_absent_from_executable_code():
    pkg_root = os.path.dirname(os.path.dirname(evidence.__file__))  # .../sentinel
    prohibited = (
        "_check_mass_assignment",
        '"role": "admin"',
        '"role":"admin"',
        "_session.put(",
        "_session.patch(",
        "_session.delete(",
    )
    offenders = []
    for dirpath, _dirs, files in os.walk(pkg_root):
        parts = dirpath.replace("\\", "/").split("/")
        if "tests" in parts or "__pycache__" in parts:
            continue
        for name in files:
            if not name.endswith(".py"):
                continue
            with open(os.path.join(dirpath, name), "r", encoding="utf-8") as fh:
                src = fh.read()
            for bad in prohibited:
                if bad in src:
                    offenders.append(f"{name}: {bad!r}")
    assert not offenders, f"prohibited executable patterns found: {offenders}"
