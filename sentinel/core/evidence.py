"""
sentinel/core/evidence.py

Evidence Artifact System.

Every probe produces a documented request/response pair.
No finding without evidence. No claim without proof.

Evidence artifacts are:
  - Stored with every finding
  - Shown in console output
  - Included in reports
  - Sanitized (no real credentials shown)
"""

import json
import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Optional
import requests as _requests
from .validator import detect_exploit_action, HardStop, _block_and_log_chokepoint

# Per-execution policy gate context — set once by run_orchestrator, read by HTTP chokepoints.
# ContextVar is safe for concurrent scans: each call context carries its own value.
_policy_gate_ctx: ContextVar = ContextVar('sentinel_policy_gate', default=None)

# Marks that an approved scan session is active. The orchestrator sets this True
# alongside the policy gate. When True, a MISSING policy gate is a fail-closed
# error (the orchestrator must have installed one). When False — the default for
# isolated unit-level helpers that intentionally run without a scan session —
# requests may proceed without a gate.
_scan_active_ctx: ContextVar = ContextVar('sentinel_scan_active', default=False)


# ── HTTP method boundary ──────────────────────────────────────────────────────
#
# Central, agent-independent gate on which HTTP methods may leave Sentinel.
# Enforced at BOTH request chokepoints (safe_request and probe_with_evidence),
# BEFORE any network I/O, and independently of the action label an agent
# declares to validate_action (e.g. "http_probe"). An agent cannot widen this
# by relabelling its action — the gate only inspects the concrete HTTP method.
#
#   GET / HEAD / OPTIONS : always allowed — non-state-changing reconnaissance.
#   PUT / PATCH / DELETE : always blocked — fail closed (HardStop). No capability
#                          and no action label can ever unlock these.
#   POST                 : blocked UNLESS the caller passes an explicit,
#                          narrowly-named capability from POST_CAPABILITIES.
#   anything else        : blocked.

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# The only capabilities permitted to issue a POST, each tied to one specific
# non-destructive workflow. POST is used solely for read-only GraphQL
# introspection and for login / auth-bypass behaviour probes — never to create,
# modify, or delete server-side state. A capability can ONLY unlock POST.
POST_CAPABILITIES = frozenset({
    "graphql_introspection",   # api_agent: read-only GraphQL introspection query
    "auth_login_probe",        # injection_agent / probe_agent: non-destructive login & auth-bypass probes
    "auth_session_login",      # auth_context: real authenticated session login (POST only, never a probe)
})


def _log_blocked_method(method: str, url: str, capability: Optional[str]) -> None:
    """Audit a blocked method without exposing credentials, headers, or request bodies."""
    from urllib.parse import urlparse
    host = urlparse(url).hostname or "?"
    print(f"[BOUNDARY] Blocked {method} request to host={host} "
          f"(capability={capability!r}) — state-changing methods are not permitted.")


def enforce_method_boundary(method: str, url: str,
                            capability: Optional[str] = None) -> str:
    """
    Fail-closed HTTP method gate. Returns the normalized (upper-case) method on
    success; raises HardStop on a blocked method. Must run before any network
    call. This is the single authority on which methods may leave Sentinel — it
    does not consult the agent's declared action label.
    """
    normalized = (method or "").strip().upper()
    if normalized in SAFE_METHODS:
        return normalized
    if normalized == "POST":
        if capability in POST_CAPABILITIES:
            return normalized
        _log_blocked_method(normalized, url, capability)
        raise HardStop(
            f"POST blocked at request boundary: capability {capability!r} is not an "
            f"approved POST capability. POST requires an explicit POST_CAPABILITIES "
            f"entry; no capability can unlock PUT/PATCH/DELETE."
        )
    _log_blocked_method(normalized, url, capability)
    raise HardStop(
        f"HTTP method {normalized!r} is blocked at the request boundary. Sentinel "
        f"may only issue GET/HEAD/OPTIONS (and capability-gated POST); "
        f"state-changing methods (PUT/PATCH/DELETE) are never sent."
    )


# ── TLS verification policy ───────────────────────────────────────────────────
#
# Certificate + hostname verification is ON by default. It is disabled ONLY for
# literal loopback targets, or for hosts an operator explicitly opts in via the
# SENTINEL_INSECURE_TLS_HOSTS environment variable (a narrow, visible lab
# exception). A ".local" suffix is NOT trusted automatically. Non-HTTPS URLs
# return True (the flag is inert without TLS) and never emit a bypass claim.

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_tls_exception_logged: set = set()


def _insecure_tls_hosts() -> frozenset:
    """Operator-approved non-loopback hosts that may skip TLS verification (opt-in)."""
    import os
    raw = os.environ.get("SENTINEL_INSECURE_TLS_HOSTS", "")
    return frozenset(h.strip().lower() for h in raw.split(",") if h.strip())


def _log_tls_exception(host: str, reason: str) -> None:
    """Make every TLS-verification bypass visible (logged once per host+reason)."""
    key = (host, reason)
    if key not in _tls_exception_logged:
        _tls_exception_logged.add(key)
        print(f"[TLS] Verification DISABLED for host={host} ({reason}). "
              f"Lab exception only — never against production targets.")


def tls_verify_for(url: str) -> bool:
    """
    Central TLS decision, used by every request chokepoint.

    Returns True (verify certificate + hostname) unless the target is a literal
    loopback host or an explicitly opted-in lab host. Non-HTTPS URLs return True
    (verify is meaningless without TLS) and do not log a bypass.
    """
    from urllib.parse import urlparse
    parsed = urlparse(url)
    if (parsed.scheme or "").lower() != "https":
        return True
    host = (parsed.hostname or "").lower()
    if host in _LOOPBACK_HOSTS:
        _log_tls_exception(host, "loopback")
        return False
    if host in _insecure_tls_hosts():
        _log_tls_exception(host, "explicit-lab-allowlist")
        return False
    return True


# ── Redirect scope policy ─────────────────────────────────────────────────────
#
# Default: no redirects. When a caller explicitly opts in (allow_redirects=True),
# redirects are followed MANUALLY and only when safe: same hostname and no
# HTTPS->HTTP downgrade. Cross-host / out-of-scope / downgrade redirects are
# blocked BEFORE the next request is sent, so Authorization and session cookies
# are never forwarded off-host. A finite hop limit prevents redirect loops.

MAX_REDIRECTS = 5
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _redirect_target_ok(from_url: str, location: str) -> tuple[bool, str]:
    """Return (allowed, reason). Only same-host, non-downgrading redirects pass."""
    from urllib.parse import urlparse, urljoin
    src = urlparse(from_url)
    dst = urlparse(urljoin(from_url, location))
    src_host = (src.hostname or "").lower()
    dst_host = (dst.hostname or "").lower()
    if dst_host and dst_host != src_host:
        return False, f"cross-host redirect ({src_host or '?'} -> {dst_host}) blocked"
    if (src.scheme or "").lower() == "https" and (dst.scheme or "").lower() == "http":
        return False, "HTTPS->HTTP downgrade redirect blocked"
    return True, "same-host"


def _log_blocked_redirect(from_url: str, location: str, reason: str) -> None:
    """Log a blocked redirect by host only — never the query string or headers."""
    from urllib.parse import urlparse, urljoin
    fh = urlparse(from_url).hostname or "?"
    th = urlparse(urljoin(from_url, location)).hostname or "?"
    print(f"[REDIRECT] Blocked {fh} -> {th}: {reason}")


@dataclass
class RequestArtifact:
    method:    str
    url:       str
    headers:   dict = field(default_factory=dict)
    body:      Optional[str] = None


@dataclass 
class ResponseArtifact:
    status_code:    int
    status_text:    str
    content_type:   str
    size_bytes:     int
    auth_required:  bool          # True if 401/403
    auth_bypassed:  bool          # True if 200 without auth header sent
    response_type:  str           # JSON | HTML | TEXT | EMPTY
    sample:         Optional[str] = None  # Sanitized snippet (max 200 chars)
    record_count:   Optional[int] = None  # If JSON array
    sensitive_fields: list[str] = field(default_factory=list)


@dataclass
class EvidenceArtifact:
    """
    A complete request/response evidence pair.
    This is proof — not inference.
    """
    request:     RequestArtifact
    response:    ResponseArtifact
    finding:     str              # What this proves
    confirmed:   bool             # Is this a confirmed vulnerability?
    notes:       list[str] = field(default_factory=list)

    def format_console(self) -> str:
        """Format for terminal output."""
        auth_str = "YES — 401/403 returned" if self.response.auth_required else \
                   "NO — data returned without credentials" if self.response.auth_bypassed else \
                   "UNKNOWN"
        
        lines = [
            f"  ┌─ Evidence ─────────────────────────────────",
            f"  │ Request:  {self.request.method} {self.request.url}",
            f"  │ Status:   {self.response.status_code} {self.response.status_text}",
            f"  │ Type:     {self.response.response_type} ({self.response.size_bytes} bytes)",
            f"  │ Auth req: {auth_str}",
        ]
        if self.response.record_count is not None:
            lines.append(f"  │ Records:  {self.response.record_count} returned")
        if self.response.sensitive_fields:
            lines.append(f"  │ Sensitive keys in JSON: {', '.join(self.response.sensitive_fields)}")
        if self.response.sample:
            lines.append(f"  │ Sample:   {self.response.sample}")
        lines.append(f"  │ Confirmed: {'YES' if self.confirmed else 'NO'}")
        lines.append(f"  └────────────────────────────────────────────")
        return "\n".join(lines)

    def format_report(self) -> str:
        """Format for markdown report."""
        auth_str = "YES (401/403)" if self.response.auth_required else \
                   "NO — accessible without credentials" if self.response.auth_bypassed else \
                   "Unknown"
        
        lines = [
            f"**Evidence Artifact**",
            f"```",
            f"Request:       {self.request.method} {self.request.url}",
            f"Status:        {self.response.status_code} {self.response.status_text}",
            f"Response type: {self.response.response_type}",
            f"Size:          {self.response.size_bytes} bytes",
            f"Auth required: {auth_str}",
        ]
        if self.response.record_count is not None:
            lines.append(f"Records:       {self.response.record_count}")
        if self.response.sensitive_fields:
            lines.append(f"Sensitive keys in JSON: {', '.join(self.response.sensitive_fields)}")
        if self.response.sample:
            lines.append(f"Sample:        {self.response.sample}")
        lines.append(f"Confirmed:     {'YES' if self.confirmed else 'NO — requires further verification'}")
        lines.append("```")
        return "\n".join(lines)


# ── Probe executor with evidence capture ─────────────────────────────────────

STATUS_TEXT = {
    200: "OK", 201: "Created", 204: "No Content",
    301: "Moved Permanently", 302: "Found",
    400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed",
    429: "Too Many Requests", 500: "Internal Server Error",
    503: "Service Unavailable",
}

SENSITIVE_FIELDS = [
    "password", "passwd", "passwordhash", "totpsecret",
    "token", "accesstoken", "authtoken", "apikey",
    "secret", "privatekey", "credential",
    "email", "username",
    "creditcard", "cardnumber", "cvv",
    "ssn", "socialsecurity",
    "address", "phone",
]


def find_sensitive_fields_in_json(content: str) -> list[str]:
    """
    Detect sensitive field names by inspecting actual JSON keys only.
    Does not substring-match on raw text — avoids false positives from
    URLs and string values that contain sensitive words
    (e.g. help_url: "/reset-password" must not flag "password").
    Returns fields from SENSITIVE_FIELDS that exist as keys in the JSON structure.
    """
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return []

    all_keys: set = set()

    def _collect_keys(obj, depth=0):
        if depth > 4:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                all_keys.add(k.lower())
                _collect_keys(v, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:3]:
                _collect_keys(item, depth + 1)

    _collect_keys(data)
    return [f for f in SENSITIVE_FIELDS if f.lower() in all_keys]


def probe_with_evidence(url: str, method: str = "GET",
                        headers: Optional[dict] = None,
                        body: Optional[dict] = None,
                        auth_sent: bool = False,
                        timeout: int = 10,
                        policy_gate=None,
                        capability: Optional[str] = None) -> tuple[Optional[_requests.Response], EvidenceArtifact]:
    """
    Execute a probe and capture full evidence artifact.
    Returns (response, artifact) — artifact always populated even on failure.
    """
    # Central method boundary FIRST — fail closed before any network I/O.
    # Same gate as safe_request: PUT/PATCH/DELETE blocked unconditionally, POST
    # only with an approved capability. Raises HardStop on a blocked method.
    method = enforce_method_boundary(method, url, capability)

    base_headers = {"User-Agent": "Sentinel-SecurityScanner/1.0"}
    if headers:
        base_headers.update(headers)

    req_artifact = RequestArtifact(
        method=method,
        url=url,
        headers={k: v for k, v in base_headers.items() if "authorization" not in k.lower()},
        body=json.dumps(body) if body else None,
    )

    # CRITICAL #2: Detect exploit-shaped payloads and block
    body_str = json.dumps(body) if body else None
    exploit_action = detect_exploit_action(method, url, body_str)
    if exploit_action:
        _block_and_log_chokepoint(
            action=exploit_action,
            target=url,
            reason=f"Exploit-shaped payload detected: {exploit_action}"
        )
        raise HardStop(
            f"Payload blocked by shape detector: '{exploit_action}' detected in request. "
            f"Sentinel is a find-only tool."
        )

    # Fail closed if an approved scan session is active but no gate was installed.
    _gate = policy_gate if policy_gate is not None else _policy_gate_ctx.get()
    if _gate is None and _scan_active_ctx.get():
        artifact = _failed_artifact(req_artifact,
                                    "PolicyGate missing under approved scan — failing closed")
        return None, artifact
    if _gate is not None:
        from .policy import policy_check_probe
        if not policy_check_probe(url, method, _gate):
            artifact = _failed_artifact(req_artifact, "Rate limit exceeded")
            return None, artifact

    # Central TLS policy (verify on by default; loopback / opt-in lab only) and
    # no automatic redirect following — same policy as safe_request.
    verify = tls_verify_for(url)
    try:
        if method == "GET":
            resp = _requests.get(url, headers=base_headers, timeout=timeout,
                                 verify=verify, allow_redirects=False)
        elif method == "POST":
            resp = _requests.post(url, json=body, headers=base_headers,
                                  timeout=timeout, verify=verify, allow_redirects=False)
        elif method == "OPTIONS":
            resp = _requests.options(url, headers=base_headers, timeout=timeout,
                                     verify=verify, allow_redirects=False)
        else:
            resp = _requests.head(url, headers=base_headers, timeout=timeout,
                                  verify=verify, allow_redirects=False)

        artifact = _build_artifact(req_artifact, resp, auth_sent)
        return resp, artifact

    except _requests.exceptions.ConnectionError:
        artifact = _failed_artifact(req_artifact, "Connection refused")
        return None, artifact
    except _requests.exceptions.Timeout:
        artifact = _failed_artifact(req_artifact, "Request timed out")
        return None, artifact
    except Exception as e:
        artifact = _failed_artifact(req_artifact, str(e)[:100])
        return None, artifact


def _build_artifact(req: RequestArtifact, resp: _requests.Response,
                    auth_sent: bool) -> EvidenceArtifact:
    """Build evidence artifact from actual HTTP response."""
    status  = resp.status_code
    ctype   = resp.headers.get("Content-Type", "")
    size    = len(resp.content)
    content = resp.text

    # Determine response type — header first, body only when small
    if "json" in ctype:
        rtype = "JSON"
    elif "html" in ctype:
        rtype = "HTML"
    elif size == 0:
        rtype = "EMPTY"
    elif size < 4096 and content[:1] in ("{", "["):
        rtype = "JSON"
    elif size > 0:
        rtype = "TEXT"
    else:
        rtype = "EMPTY"

    # Auth analysis
    auth_required = status in (401, 403)
    auth_bypassed = (status == 200 and not auth_sent and size > 100)

    # Count records if JSON array
    record_count = None
    if rtype == "JSON":
        try:
            data = json.loads(content)
            if isinstance(data, list):
                record_count = len(data)
            elif isinstance(data, dict):
                for key in ["data", "items", "results"]:
                    if key in data and isinstance(data[key], list):
                        record_count = len(data[key])
                        break
        except (json.JSONDecodeError, ValueError):
            pass

    # Detect sensitive fields — delegate to canonical key-inspection function
    sensitive = find_sensitive_fields_in_json(content) if rtype == "JSON" else []

    # Build sanitized sample
    sample = _build_sample(content, rtype, status)

    # Determine if confirmed vulnerability
    confirmed = (
        status == 200 and
        not auth_sent and
        size > 200 and
        rtype == "JSON" and
        not _is_spa_shell(size, ctype)
    )

    resp_artifact = ResponseArtifact(
        status_code=status,
        status_text=STATUS_TEXT.get(status, str(status)),
        content_type=ctype[:60],
        size_bytes=size,
        auth_required=auth_required,
        auth_bypassed=auth_bypassed,
        response_type=rtype,
        sample=sample,
        record_count=record_count,
        sensitive_fields=sensitive[:5],
    )

    return EvidenceArtifact(
        request=req,
        response=resp_artifact,
        finding=_infer_finding(status, auth_bypassed, sensitive, record_count),
        confirmed=confirmed,
    )


def _build_sample(content: str, rtype: str, status: int) -> Optional[str]:
    """Build a sanitized sample snippet — max 200 chars."""
    if not content or status not in (200, 400, 500):
        return None

    if rtype == "JSON":
        try:
            data = json.loads(content)
            # Take first record or top-level keys
            if isinstance(data, list) and data:
                sample = json.dumps(data[0])[:200]
            elif isinstance(data, dict):
                sample = json.dumps({k: "..." for k in list(data.keys())[:5]})
            else:
                sample = content[:200]
            # Sanitize — replace actual values of sensitive fields
            sample = _sanitize_sample(sample)
            return sample[:200]
        except (json.JSONDecodeError, ValueError):
            return content[:100]

    if rtype == "HTML":
        if _is_spa_shell(len(content.encode()), "text/html"):
            return "[Angular/React SPA shell — not real data]"
        return content[:100].replace("\n", " ").strip()

    return content[:100]


def _sanitize_sample(sample: str) -> str:
    """Replace sensitive values with [REDACTED]."""
    patterns = [
        (r'"password"\s*:\s*"[^"]*"',     '"password": "[REDACTED]"'),
        (r'"passwordHash"\s*:\s*"[^"]*"', '"passwordHash": "[REDACTED]"'),
        (r'"token"\s*:\s*"[^"]*"',        '"token": "[REDACTED]"'),
        (r'"secret"\s*:\s*"[^"]*"',       '"secret": "[REDACTED]"'),
        (r'"apiKey"\s*:\s*"[^"]*"',       '"apiKey": "[REDACTED]"'),
    ]
    for pattern, replacement in patterns:
        sample = re.sub(pattern, replacement, sample, flags=re.IGNORECASE)
    return sample


def _is_spa_shell(size: int, content_type: str) -> bool:
    """Detect if response is a SPA fallback shell."""
    return (70000 < size < 82000 and "html" in content_type.lower())


def _infer_finding(status: int, auth_bypassed: bool,
                   sensitive: list, record_count: Optional[int]) -> str:
    """Infer what this evidence proves."""
    if auth_bypassed and sensitive:
        return f"Unauthenticated access returns sensitive fields: {', '.join(sensitive[:3])}"
    if auth_bypassed and record_count:
        return f"Unauthenticated access returns {record_count} records"
    if auth_bypassed:
        return "Endpoint accessible without authentication"
    if status == 401:
        return "Authentication enforced — endpoint protected"
    if status == 403:
        return "Authorization enforced — access denied"
    if status == 404:
        return "Endpoint does not exist"
    return f"HTTP {status} — requires manual review"


def _failed_artifact(req: RequestArtifact, error: str) -> EvidenceArtifact:
    return EvidenceArtifact(
        request=req,
        response=ResponseArtifact(
            status_code=0,
            status_text=f"Failed: {error}",
            content_type="",
            size_bytes=0,
            auth_required=False,
            auth_bypassed=False,
            response_type="EMPTY",
        ),
        finding="Probe failed — no evidence captured",
        confirmed=False,
        notes=[error],
    )


def classify_failure(reason: str) -> str:
    """
    Map an exception message or error string to a structured failure class.

    Failure classes:
        timeout            — request timed out waiting for response
        dns                — hostname could not be resolved
        tls                — TLS/SSL handshake or certificate error
        connection_refused — TCP connection actively refused
        other              — all other errors

    Single definition here — agents import this rather than duplicate it.
    Called inside safe_request at the catch site so failure_class is always
    derived from the real exception, never from a synthetic string.
    """
    r = reason.lower()
    if "timeout" in r or "timed out" in r:
        return "timeout"
    if ("name or service not known" in r or "nodename nor servname" in r
            or "failed to resolve" in r or "dns" in r
            or "getaddrinfo" in r):
        return "dns"
    if "ssl" in r or "tls" in r or "certificate" in r or "handshake" in r:
        return "tls"
    if "connection refused" in r or "connection reset" in r or "econnrefused" in r:
        return "connection_refused"
    return "other"


# ── Structured failure response ───────────────────────────────────────────────

class FailedResponse:
    """
    Returned by safe_request on any network failure.

    Contract:
        success  → real requests.Response  (status_code >= 1, ok reflects HTTP status)
        failure  → FailedResponse          (status_code == 0, ok == False)
        never    → None

    Mimics only the fields agents actually use. Does not attempt to fully
    replicate requests.Response — that would create a maintenance burden
    and hide the distinction between a real response and a failure.

    Fields:
        status_code    Always 0 — distinguishes failure from any real HTTP status
        ok             Always False
        text           Always empty string
        content        Always empty bytes
        headers        Always empty dict
        failure_class  Classified failure type: timeout|dns|tls|connection_refused|other
        failure_reason Original exception message — preserved for debugging

    Methods:
        .json()  Raises ValueError — a failed request is not valid JSON.
                 Message includes failure_reason so callers can log the cause.
    """

    def __init__(self, failure_class: str, failure_reason: str) -> None:
        self.status_code:   int   = 0
        self.ok:            bool  = False
        self.text:          str   = ""
        self.content:       bytes = b""
        self.headers:       dict  = {}
        self.failure_class: str   = failure_class
        self.failure_reason: str  = failure_reason

    def json(self):
        """
        Raise ValueError — a failed request has no JSON body.
        Agents already catch ValueError from real failed parses;
        this keeps behavior honest and consistent.
        """
        raise ValueError(
            f"FailedResponse has no JSON body "
            f"[{self.failure_class}]: {self.failure_reason}"
        )

    def __bool__(self) -> bool:
        """
        FailedResponse is falsy.
        Existing agent guards using `if not resp:` continue to work correctly
        alongside new guards using `if not resp.ok:`.
        """
        return False

    def __repr__(self) -> str:
        return (f"FailedResponse(failure_class={self.failure_class!r}, "
                f"failure_reason={self.failure_reason[:60]!r})")


def safe_request(method: str, url: str, headers: Optional[dict] = None,
                 timeout: int = 10, policy_gate=None,
                 capability: Optional[str] = None, session=None,
                 allow_redirects: bool = False,
                 **kwargs) -> "_requests.Response | FailedResponse":
    """
    Safe HTTP request wrapper for agents.

    Contract:
        Returns requests.Response on success.
        Returns FailedResponse on ANY network error — never returns None.

    Benefits over raw requests:
        - Never returns None — eliminates per-call-site None guards
        - Failure class classified at catch site from real exception
        - Original exception preserved on FailedResponse.failure_reason
        - Central method boundary, TLS policy, redirect policy, and rate limiting
          all enforced here regardless of the transport passed in
        - TLS verified by default; disabled only for loopback / opted-in lab hosts
        - System proxy bypassed via proxies={} for direct scan-target connections
        - Optional `session` transport (requests.Session) preserves cookies for
          authenticated scans WITHOUT bypassing any control
        - Always sets User-Agent

    Redirects:
        Default is no redirects. Pass allow_redirects=True to follow ONLY
        same-host, non-downgrading redirects (handled manually, budget-counted,
        hop-limited). Cross-host / downgrade redirects are blocked before dispatch,
        so credentials are never forwarded off-host.

    Migration from old guards:
        Old:  if resp is None: continue          ← still works (FailedResponse is falsy)
        New:  if not resp.ok: continue           ← preferred going forward
        Both patterns work simultaneously during 7c migration.

    Usage:
        resp = safe_request("GET", url, headers=HEADERS, timeout=10)
        if not resp.ok:
            # handle failure — resp.failure_class and resp.failure_reason available
            continue
    """
    # Central method boundary FIRST — fail closed before any network I/O, TLS, or
    # payload inspection. Blocks PUT/PATCH/DELETE unconditionally and POST unless
    # an approved capability is supplied. Raises HardStop on a blocked method.
    # Runs regardless of `session`, so an authenticated transport cannot bypass it.
    method = enforce_method_boundary(method, url, capability)

    base_headers = {"User-Agent": "Sentinel-SecurityScanner/1.0"}
    if headers:
        base_headers.update(headers)

    # Exploit-shaped payload detector.
    body_str = None
    if "json" in kwargs:
        body_str = json.dumps(kwargs.get("json"))
    elif "data" in kwargs:
        body_str = str(kwargs.get("data"))
    exploit_action = detect_exploit_action(method, url, body_str)
    if exploit_action:
        _block_and_log_chokepoint(
            action=exploit_action,
            target=url,
            reason=f"Exploit-shaped payload detected: {exploit_action}"
        )
        raise HardStop(
            f"Payload blocked by shape detector: '{exploit_action}' detected in request. "
            f"Sentinel is a find-only tool."
        )

    # Resolve the policy gate. Fail closed if an approved scan session is active
    # but no gate was installed (a wiring regression must not silently un-throttle).
    _gate = policy_gate if policy_gate is not None else _policy_gate_ctx.get()
    if _gate is None and _scan_active_ctx.get():
        return FailedResponse(
            failure_class="policy_missing",
            failure_reason="Approved scan session active but no PolicyGate installed — failing closed.",
        )

    transport = session if session is not None else _requests
    current_url = url
    hops = 0
    while True:
        # Every request — the initial one and each followed redirect — consumes budget.
        if _gate is not None:
            from .policy import policy_check_probe
            if not policy_check_probe(current_url, method, _gate):
                return FailedResponse(failure_class="rate_limit",
                                      failure_reason="Rate limit exceeded")

        verify = tls_verify_for(current_url)
        try:
            resp = transport.request(
                method, current_url,   # normalized + validated by enforce_method_boundary
                headers=base_headers,
                timeout=timeout,
                verify=verify,
                allow_redirects=False,   # redirects handled manually and safely below
                proxies={"http": "", "https": ""},  # bypass system proxy for scan targets
                **kwargs,
            )
        except Exception as e:
            reason = str(e)
            return FailedResponse(failure_class=classify_failure(reason), failure_reason=reason)

        # No redirect following unless the caller explicitly opted in.
        if not allow_redirects or getattr(resp, "status_code", 0) not in _REDIRECT_STATUSES:
            return resp
        location = resp.headers.get("Location") if getattr(resp, "headers", None) else None
        if not location:
            return resp

        ok, reason = _redirect_target_ok(current_url, location)
        if not ok:
            _log_blocked_redirect(current_url, location, reason)
            return FailedResponse(failure_class="blocked_redirect", failure_reason=reason)

        hops += 1
        if hops > MAX_REDIRECTS:
            return FailedResponse(failure_class="redirect_limit",
                                  failure_reason=f"Exceeded {MAX_REDIRECTS} redirects")

        from urllib.parse import urljoin
        current_url = urljoin(current_url, location)
        # 301/302/303 demote the follow-up to a bodiless GET (standard browser behaviour).
        if resp.status_code in (301, 302, 303):
            method = "GET"
            kwargs.pop("json", None)
            kwargs.pop("data", None)


# For type hints
from typing import Optional
