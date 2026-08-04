"""
tests/test_transport_boundary.py

Phase 2 — transport-boundary hardening. Proves, without any network access:

  * AuthContext routes all traffic through safe_request (method boundary, TLS,
    redirects, PolicyGate) and cannot issue state-changing methods.
  * TLS is verified by default and disabled only for loopback / explicitly
    opted-in lab hosts — never for arbitrary ".local" names.
  * Redirects are off by default; when enabled, only same-host, non-downgrading
    redirects are followed, cross-host/out-of-scope/downgrade are blocked before
    the next request, and a finite hop limit prevents loops.
  * PolicyGate budget is consumed by every request path (including AuthContext and
    each redirect hop), exhaustion blocks before transport, and a missing gate
    under an approved scan fails closed.

All transports are stubbed; no test contacts a real target and none needs creds.
"""

import types
import pytest
from unittest.mock import MagicMock
import requests

from sentinel.core import evidence
from sentinel.core.evidence import (
    safe_request, probe_with_evidence, enforce_method_boundary,
    tls_verify_for, POST_CAPABILITIES, MAX_REDIRECTS,
    FailedResponse, _policy_gate_ctx, _scan_active_ctx,
)
from sentinel.core.validator import HardStop
from sentinel.core.auth_context import AuthContext
from sentinel.core.policy import PolicyGate, PolicyProfile


# ── fakes ─────────────────────────────────────────────────────────────────────

def _resp(status=200, headers=None):
    return types.SimpleNamespace(status_code=status, headers=headers or {},
                                 content=b'{"ok":1}', ok=(200 <= status < 300))


def _redirect(location, status=302):
    return types.SimpleNamespace(status_code=status, headers={"Location": location})


class Recorder:
    """A .request(method, url, **kwargs) transport that records calls and replays a script."""
    def __init__(self, script=None, default=None):
        self.calls = []
        self.script = script or {}
        self.default = default if default is not None else _resp(200)

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.script.get(url, self.default)


def _gate(total=100, per_ep=100):
    return PolicyGate(profile=PolicyProfile.PROBE,
                      max_requests_total=total, max_requests_per_ep=per_ep)


def _logged_in_auth():
    auth = AuthContext()
    auth.logged_in = True
    return auth


# ══════════════════════════════════════════════════════════════════════════════
# A. AuthContext routing
# ══════════════════════════════════════════════════════════════════════════════

def test_authcontext_get_reaches_boundary(monkeypatch):            # control 1
    auth = _logged_in_auth()
    rec = Recorder()
    monkeypatch.setattr(auth._session, "request", rec.request)
    resp = auth.get("http://localhost:3000/api/users")
    assert resp.status_code == 200
    assert len(rec.calls) == 1
    method, _url, kw = rec.calls[0]
    assert method == "GET"
    assert kw.get("allow_redirects") is False   # boundary-imposed
    assert "verify" in kw                        # central TLS applied


def test_login_routes_post_through_boundary_with_dedicated_capability(monkeypatch):  # controls 2, 3
    auth = AuthContext()
    seen = []
    real = evidence.enforce_method_boundary
    monkeypatch.setattr(evidence, "enforce_method_boundary",
                        lambda method, url, capability=None:
                        (seen.append((method.upper(), capability)) or real(method, url, capability)))
    rec = Recorder(default=_resp(401))
    monkeypatch.setattr(auth._session, "request", rec.request)
    auth.login("http://localhost:3000", "u@example.test", "pw")
    # The authentication POST reached the boundary under the dedicated capability.
    assert ("POST", "auth_session_login") in seen
    assert rec.calls and all(c[0] == "POST" for c in rec.calls)


def test_authenticated_post_requires_auth_session_login():          # control 3
    assert "auth_session_login" in POST_CAPABILITIES
    # The capability unlocks ONLY POST — never a state-changing method.
    for m in ("PUT", "PATCH", "DELETE"):
        with pytest.raises(HardStop):
            enforce_method_boundary(m, "http://localhost/x", "auth_session_login")
    assert enforce_method_boundary("POST", "http://localhost/x", "auth_session_login") == "POST"


def test_authcontext_post_fails_closed_without_capability(monkeypatch):   # controls 3, 4
    auth = _logged_in_auth()
    monkeypatch.setattr(auth._session, "request", Recorder().request)
    with pytest.raises(HardStop):
        auth.post("http://localhost/x", json={"a": 1})   # no capability -> blocked
    rec = Recorder()
    monkeypatch.setattr(auth._session, "request", rec.request)
    auth.post("http://localhost/x", capability="auth_session_login", json={"a": 1})
    assert rec.calls and rec.calls[0][0] == "POST"


def test_authcontext_cannot_issue_state_changing_methods(monkeypatch):    # control 4
    auth = _logged_in_auth()
    for verb in ("put", "patch", "delete", "request"):
        assert not hasattr(auth, verb)
    monkeypatch.setattr(auth._session, "request", Recorder().request)
    # Even using the authenticated session as transport, the gate blocks writes.
    for m in ("PUT", "PATCH", "DELETE"):
        with pytest.raises(HardStop):
            safe_request(m, "http://localhost/x", session=auth._session)


def test_authcontext_uses_persistent_session_transport(monkeypatch):      # control 5
    auth = _logged_in_auth()
    sess_rec = Recorder()
    mod_rec = Recorder()
    monkeypatch.setattr(auth._session, "request", sess_rec.request)
    monkeypatch.setattr(evidence._requests, "request", mod_rec.request)
    auth.get("http://localhost/x")
    # Traffic used the authenticated Session (its cookie jar), not the shared module transport.
    assert len(sess_rec.calls) == 1
    assert len(mod_rec.calls) == 0


def test_authcontext_failure_uses_central_classification(monkeypatch):    # control 6
    auth = _logged_in_auth()

    def boom(method, url, **kw):
        raise requests.exceptions.ConnectionError("connection refused")

    monkeypatch.setattr(auth._session, "request", boom)
    resp = auth.get("http://localhost/x")
    assert isinstance(resp, FailedResponse)
    assert resp.failure_class            # classified centrally
    assert not resp                      # falsy, drop-in for callers


def test_authcontext_does_not_log_or_store_credentials(monkeypatch, capsys):   # control 7
    auth = _logged_in_auth()
    auth._session.headers.update({"Authorization": "Bearer SECRET_TOKEN_123"})
    monkeypatch.setattr(auth._session, "request", Recorder().request)
    resp = auth.get("http://localhost/x")
    out = capsys.readouterr().out
    assert "SECRET_TOKEN_123" not in out          # never logged
    assert not hasattr(resp, "evidence")          # safe_request stores no artifact


# ══════════════════════════════════════════════════════════════════════════════
# B. TLS verification
# ══════════════════════════════════════════════════════════════════════════════

def test_tls_non_loopback_https_verifies():                         # control 8
    assert tls_verify_for("https://scanme.example.com/path") is True


def test_tls_localhost_loopback_exception():                        # control 9
    assert tls_verify_for("https://localhost:3000/") is False


def test_tls_127_loopback_exception():                              # control 10
    assert tls_verify_for("https://127.0.0.1/") is False


def test_tls_ipv6_loopback_exception():                             # control 11
    assert tls_verify_for("https://[::1]:8443/") is False


def test_tls_arbitrary_dot_local_not_trusted():                     # control 12
    assert tls_verify_for("https://printer.local/") is True
    assert tls_verify_for("https://anything.local/x") is True


def test_probe_with_evidence_follows_central_tls(monkeypatch):      # control 13
    calls = []
    monkeypatch.setattr(evidence._requests, "get",
                        lambda url, **kw: calls.append(kw) or types.SimpleNamespace(status_code=200))
    monkeypatch.setattr(evidence, "_build_artifact", lambda *a, **k: "ART")
    probe_with_evidence("https://example.com/x", method="GET")
    assert calls[0]["verify"] is True
    assert calls[0]["allow_redirects"] is False
    calls.clear()
    probe_with_evidence("https://localhost/x", method="GET")
    assert calls[0]["verify"] is False


def test_explicit_lab_tls_exception_is_narrow(monkeypatch):         # control 14
    assert tls_verify_for("https://lab.internal:8443/") is True     # not opted in
    monkeypatch.setenv("SENTINEL_INSECURE_TLS_HOSTS", "lab.internal, other.host")
    assert tls_verify_for("https://lab.internal:8443/") is False    # opted in
    assert tls_verify_for("https://not.listed/") is True            # still verified


def test_safe_request_verify_true_for_non_loopback(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    safe_request("GET", "https://example.com/x")
    assert rec.calls[0][2]["verify"] is True


def test_safe_request_verify_false_for_loopback(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    safe_request("GET", "https://localhost/x")
    assert rec.calls[0][2]["verify"] is False


def test_http_url_does_not_disable_or_claim_tls():
    # Non-HTTPS returns True (verify inert) and must not be treated as a bypass.
    assert tls_verify_for("http://example.com/x") is True


# ══════════════════════════════════════════════════════════════════════════════
# C. Redirect scope
# ══════════════════════════════════════════════════════════════════════════════

def test_redirects_disabled_by_default(monkeypatch):               # control 15
    rec = Recorder(default=_redirect("http://localhost/next"))
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "http://localhost/start")           # allow_redirects defaults False
    assert resp.status_code == 302
    assert len(rec.calls) == 1                                     # not followed


def test_same_host_redirect_followed_only_when_enabled(monkeypatch):   # control 16
    script = {
        "http://localhost/start": _redirect("http://localhost/final"),
        "http://localhost/final": _resp(200),
    }
    rec = Recorder(script=script)
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "http://localhost/start", allow_redirects=True)
    assert resp.status_code == 200
    assert [u for (_, u, _) in rec.calls] == ["http://localhost/start", "http://localhost/final"]


def test_cross_host_redirect_blocked_before_second_request(monkeypatch):   # control 17
    rec = Recorder(script={"http://localhost/start": _redirect("http://evil.example/x")})
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "http://localhost/start", allow_redirects=True)
    assert isinstance(resp, FailedResponse)
    assert resp.failure_class == "blocked_redirect"
    assert len(rec.calls) == 1


def test_out_of_scope_redirect_blocked(monkeypatch):               # control 18
    rec = Recorder(script={"https://target.test/start": _redirect("https://other-target.test/x")})
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "https://target.test/start", allow_redirects=True)
    assert isinstance(resp, FailedResponse)
    assert resp.failure_class == "blocked_redirect"
    assert len(rec.calls) == 1


def test_https_to_http_downgrade_blocked(monkeypatch):             # control 19
    rec = Recorder(script={"https://localhost/start": _redirect("http://localhost/start")})
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "https://localhost/start", allow_redirects=True)
    assert isinstance(resp, FailedResponse)
    assert resp.failure_class == "blocked_redirect"
    assert len(rec.calls) == 1


def test_authorization_not_forwarded_cross_host(monkeypatch):      # control 20
    rec = Recorder(script={"https://target.test/start": _redirect("https://evil.test/x")})
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "https://target.test/start", allow_redirects=True,
                        headers={"Authorization": "Bearer SEKRET"})
    assert isinstance(resp, FailedResponse)          # blocked
    assert len(rec.calls) == 1                       # cross-host hop never sent
    assert rec.calls[0][1] == "https://target.test/start"


def test_redirect_loop_stops_at_limit(monkeypatch):                # control 21
    rec = Recorder(default=_redirect("https://localhost/loop"))
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "https://localhost/loop", allow_redirects=True)
    assert isinstance(resp, FailedResponse)
    assert resp.failure_class == "redirect_limit"
    assert len(rec.calls) == MAX_REDIRECTS + 1


def test_each_permitted_redirect_consumes_budget(monkeypatch):     # control 22
    gate = _gate()
    script = {
        "https://localhost/a": _redirect("https://localhost/b"),
        "https://localhost/b": _redirect("https://localhost/c"),
        "https://localhost/c": _resp(200),
    }
    rec = Recorder(script=script)
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "https://localhost/a", allow_redirects=True, policy_gate=gate)
    assert resp.status_code == 200
    assert gate.total_requests == 3      # a, b, c each counted


# ══════════════════════════════════════════════════════════════════════════════
# D. PolicyGate
# ══════════════════════════════════════════════════════════════════════════════

def test_normal_request_consumes_budget(monkeypatch):              # control 23
    gate = _gate()
    monkeypatch.setattr(evidence._requests, "request", Recorder().request)
    safe_request("GET", "http://localhost/x", policy_gate=gate)
    assert gate.total_requests == 1


def test_authcontext_request_consumes_budget(monkeypatch):         # control 24
    gate = _gate()
    token = _policy_gate_ctx.set(gate)
    try:
        auth = _logged_in_auth()
        monkeypatch.setattr(auth._session, "request", Recorder().request)
        auth.get("http://localhost/x")
        assert gate.total_requests == 1
    finally:
        _policy_gate_ctx.reset(token)


def test_probe_with_evidence_consumes_budget(monkeypatch):         # control 25
    gate = _gate()
    monkeypatch.setattr(evidence._requests, "get",
                        lambda url, **kw: types.SimpleNamespace(status_code=200))
    monkeypatch.setattr(evidence, "_build_artifact", lambda *a, **k: "ART")
    probe_with_evidence("http://localhost/x", method="GET", policy_gate=gate)
    assert gate.total_requests == 1


def test_exhausted_budget_blocks_before_transport(monkeypatch):    # control 26
    gate = _gate(total=0, per_ep=0)
    rec = Recorder()
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "http://localhost/x", policy_gate=gate)
    assert isinstance(resp, FailedResponse)
    assert resp.failure_class == "rate_limit"
    assert len(rec.calls) == 0


def test_missing_gate_fails_closed_when_scan_active(monkeypatch):  # control 27
    token = _scan_active_ctx.set(True)
    try:
        rec = Recorder()
        monkeypatch.setattr(evidence._requests, "request", rec.request)
        resp = safe_request("GET", "http://localhost/x")           # no gate installed
        assert isinstance(resp, FailedResponse)
        assert resp.failure_class == "policy_missing"
        assert len(rec.calls) == 0
    finally:
        _scan_active_ctx.reset(token)


def test_non_session_helper_runs_without_gate(monkeypatch):        # control 28
    # Default context: no active scan, no gate -> an isolated helper call proceeds.
    assert _scan_active_ctx.get() is False
    rec = Recorder()
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    resp = safe_request("GET", "http://localhost/x")
    assert resp.status_code == 200
    assert len(rec.calls) == 1


# ══════════════════════════════════════════════════════════════════════════════
# E. Phase-1 controls remain intact (regression sentinel; full proof = other suites)
# ══════════════════════════════════════════════════════════════════════════════

def test_phase1_controls_intact(monkeypatch):
    assert {"graphql_introspection", "auth_login_probe"} <= POST_CAPABILITIES
    rec = Recorder()
    monkeypatch.setattr(evidence._requests, "request", rec.request)
    # GET/HEAD/OPTIONS allowed; PUT/PATCH/DELETE blocked before transport.
    for m in ("GET", "HEAD", "OPTIONS"):
        safe_request(m, "http://localhost/x")
    n_ok = len(rec.calls)
    for m in ("PUT", "PATCH", "DELETE"):
        with pytest.raises(HardStop):
            safe_request(m, "http://localhost/x")
    assert len(rec.calls) == n_ok        # no state-changing method reached transport
    # POST still needs a capability.
    with pytest.raises(HardStop):
        safe_request("POST", "http://localhost/x", json={"a": 1})
