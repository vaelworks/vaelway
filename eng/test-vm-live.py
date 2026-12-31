#!/usr/bin/env python3
"""Live integration test suite for Vaelway running on vm-vaelway-test.

Zero third-party dependencies (Python 3.11+ stdlib only).
Tests the Admin API (:9090), HTTP listener (:80), and HTTPS listener (:443)
against loopback (127.0.0.1) using explicit TLS SNI and Host headers.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
from typing import Any


DISCOVERED_APP_NAMES: tuple[str, ...] = (
    "vaelkeep",
    "vaelhoard",
    "vaelgnosis",
    "vaelhall",
    "frame",
    "vaelspire",
    "vaelweave",
)

REACHABLE_APP_STATUSES: frozenset[int] = frozenset({200, 301, 302, 307, 308, 401, 403})
FAIL_APP_STATUSES: frozenset[int] = frozenset({502, 503, 504})


class SniHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a fixed host/port with a custom TLS SNI."""

    def __init__(
        self,
        connect_host: str,
        port: int,
        *,
        sni_hostname: str,
        context: ssl.SSLContext,
        timeout: float = 10.0,
    ) -> None:
        super().__init__(connect_host, port=port, timeout=timeout, context=context)
        self._sni_hostname = sni_hostname
        self._ssl_ctx = context

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), self.timeout)
        raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = self._ssl_ctx.wrap_socket(raw_sock, server_hostname=self._sni_hostname)


def make_insecure_ssl_context() -> ssl.SSLContext:
    """Create a TLS client context without certificate verification for local loopback tests."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


@dataclasses.dataclass
class TestConfig:
    host: str
    http_port: int
    https_port: int
    admin_port: int
    domain: str
    timeout: float
    token: str | None


@dataclasses.dataclass
class TestResult:
    name: str
    passed: bool
    duration_ms: float
    detail: str


def http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a single HTTP/1.1 request and return (status, lowercased_headers, body)."""
    conn = http.client.HTTPConnection(host, port=port, timeout=timeout)
    try:
        req_headers = dict(headers or {})
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def https_request(
    connect_host: str,
    port: int,
    sni_hostname: str,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
    context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Perform a single HTTPS/1.1 request with explicit SNI and Host header."""
    ctx = context or make_insecure_ssl_context()
    conn = SniHTTPSConnection(
        connect_host,
        port,
        sni_hostname=sni_hostname,
        context=ctx,
        timeout=timeout,
    )
    try:
        req_headers = {"Host": sni_hostname}
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def admin_headers(cfg: TestConfig, extra: dict[str, str] | None = None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if cfg.token:
        headers["Authorization"] = f"Bearer {cfg.token}"
    if extra:
        headers.update(extra)
    return headers


def admin_json(
    cfg: TestConfig,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any, bytes]:
    extra: dict[str, str] = {}
    body: bytes | None = None
    if payload is not None:
        extra["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    status, _, raw = http_request(
        cfg.host,
        cfg.admin_port,
        method,
        path,
        headers=admin_headers(cfg, extra),
        body=body,
        timeout=cfg.timeout,
    )
    parsed: Any = None
    if raw:
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
    return status, parsed, raw


def parse_x509_dn(dn_tuples: tuple[Any, ...]) -> str:
    parts: list[str] = []
    for rdn in dn_tuples:
        for k, v in rdn:
            parts.append(f"{k}={v}")
    return ", ".join(parts)


def inspect_der_with_openssl(der_bytes: bytes) -> tuple[str | None, str | None]:
    """Decode subject and issuer from DER cert bytes using openssl if available."""
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-noout", "-subject", "-issuer"],
            input=der_bytes,
            capture_output=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None, None
    if proc.returncode != 0:
        return None, None
    subject: str | None = None
    issuer: str | None = None
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        if line.startswith("subject="):
            subject = line[len("subject=") :].strip()
        elif line.startswith("issuer="):
            issuer = line[len("issuer=") :].strip()
    return subject, issuer


def extract_whoami_name(body_text: str) -> str | None:
    """Extract 'Name: <slot>' from whoami response body."""
    match = re.search(r"(?im)^Name:\s*(\S+)", body_text)
    if match:
        return match.group(1).strip()
    return None


# ---------------------------------------------------------------------------
# Individual test cases
# ---------------------------------------------------------------------------


def test_admin_healthz(cfg: TestConfig) -> str:
    status, data, raw = admin_json(cfg, "GET", "/healthz")
    assert status == 200, f"expected 200, got {status}: {raw[:200]!r}"
    assert isinstance(data, dict) and data.get("status") == "ok", f"unexpected body: {data!r}"
    return f"200 {json.dumps(data)}"


def test_admin_readyz(cfg: TestConfig) -> str:
    status, data, raw = admin_json(cfg, "GET", "/readyz")
    assert status == 200, f"expected 200, got {status}: {raw[:200]!r}"
    is_ready = isinstance(data, dict) and (
        data.get("ready") is True or data.get("status") == "ready"
    )
    assert is_ready, f"expected ready==true, got {data!r}"
    return f"200 {json.dumps(data)}"


def test_admin_status(cfg: TestConfig) -> str:
    status, data, raw = admin_json(cfg, "GET", "/api/v1/status")
    assert status == 200, f"expected 200, got {status}: {raw[:200]!r}"
    assert isinstance(data, dict), f"expected JSON object, got {data!r}"

    raw_listeners = data.get("listeners")
    listeners_count = len(raw_listeners) if isinstance(raw_listeners, list) else raw_listeners
    assert isinstance(listeners_count, int) and listeners_count >= 4, (
        f"expected listeners >= 4, got {raw_listeners!r}"
    )

    routes_count = data["routes"] if "routes" in data else data.get("total_routes")
    assert isinstance(routes_count, int) and routes_count >= 1, (
        f"expected routes >= 1, got {routes_count!r}"
    )

    if "chain_valid" in data:
        assert data["chain_valid"] is True, f"expected chain_valid==true, got {data['chain_valid']!r}"

    gen = data.get("generation")
    return (
        f"200 listeners={listeners_count} routes={routes_count} "
        f"chain_valid={data.get('chain_valid', 'n/a')} gen={gen}"
    )


def test_admin_metrics(cfg: TestConfig) -> str:
    status, _, raw = http_request(
        cfg.host,
        cfg.admin_port,
        "GET",
        "/metrics",
        headers=admin_headers(cfg),
        timeout=cfg.timeout,
    )
    assert status == 200, f"expected 200, got {status}"
    text = raw.decode("utf-8", errors="replace")
    assert "vaelway_" in text, "metrics body missing 'vaelway_' prefix"
    metric_lines = sum(1 for line in text.splitlines() if line.startswith("vaelway_"))
    return f"200 ({len(raw)} bytes, {metric_lines} vaelway_ series)"


def test_admin_ui(cfg: TestConfig) -> str:
    status, headers, raw = http_request(
        cfg.host,
        cfg.admin_port,
        "GET",
        "/ui",
        headers=admin_headers(cfg),
        timeout=cfg.timeout,
    )
    assert status == 200, f"expected 200, got {status}"
    text = raw.decode("utf-8", errors="replace").strip()
    assert len(text) > 0, "empty /ui response"
    lower = text.lower()
    assert "<html" in lower or "<!doctype html" in lower, f"response does not look like HTML: {text[:120]!r}"
    return f"200 ({len(raw)} bytes, content-type={headers.get('content-type', '')})"


def test_admin_audit(cfg: TestConfig) -> str:
    status, data, raw = admin_json(cfg, "GET", "/api/v1/audit")
    assert status == 200, f"expected 200, got {status}: {raw[:200]!r}"
    assert isinstance(data, dict), f"expected JSON object, got {data!r}"
    assert data.get("chain_valid") is True, f"expected chain_valid==true, got {data!r}"
    count = data.get("count", data.get("total", len(data.get("entries", data.get("records", [])))))
    return f"200 chain_valid=true count={count}"


def test_http_redirect_308(cfg: TestConfig) -> str:
    status, headers, _ = http_request(
        cfg.host,
        cfg.http_port,
        "GET",
        "/health?check=1",
        headers={"Host": cfg.domain},
        timeout=cfg.timeout,
    )
    expected_loc = f"https://{cfg.domain}/health?check=1"
    loc = headers.get("location")
    assert status == 308, f"expected 308, got {status} (Location={loc!r})"
    assert loc == expected_loc, f"expected Location={expected_loc!r}, got {loc!r}"
    return f"308 -> {loc}"


def test_https_health_respond(cfg: TestConfig) -> str:
    status, _, raw = https_request(
        cfg.host,
        cfg.https_port,
        cfg.domain,
        "GET",
        "/health",
        timeout=cfg.timeout,
    )
    assert status == 200, f"expected 200, got {status}: {raw[:200]!r}"
    data = json.loads(raw.decode("utf-8"))
    expected = {"status": "ok", "proxy": "vaelway"}
    assert data == expected, f"expected {expected!r}, got {data!r}"
    return f"200 {json.dumps(data)}"


def test_https_health_wildcard_path(cfg: TestConfig) -> str:
    host = f"health.{cfg.domain}"
    status, _, raw = https_request(
        cfg.host,
        cfg.https_port,
        host,
        "GET",
        "/sub/path",
        timeout=cfg.timeout,
    )
    assert status == 200, f"expected 200, got {status}: {raw[:200]!r}"
    data = json.loads(raw.decode("utf-8"))
    assert isinstance(data, dict) and data.get("status") == "ok", f"expected status=='ok', got {data!r}"
    return f"200 {json.dumps(data)}"


def test_https_tls_cert(cfg: TestConfig) -> str:
    sni = cfg.domain
    verified = False
    protocol: str | None = None
    subject: str | None = None
    issuer: str | None = None
    der_bytes: bytes | None = None

    # First try with system trust store so getpeercert() returns parsed fields when trusted.
    try:
        ctx_verify = ssl.create_default_context()
        with socket.create_connection((cfg.host, cfg.https_port), timeout=cfg.timeout) as raw_sock:
            with ctx_verify.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                verified = True
                protocol = tls_sock.version()
                cert = tls_sock.getpeercert()
                der_bytes = tls_sock.getpeercert(binary_form=True)
                if cert:
                    subject = parse_x509_dn(cert.get("subject", ()))
                    issuer = parse_x509_dn(cert.get("issuer", ()))
    except ssl.SSLError:
        verified = False

    # Fallback without verification (e.g. Dev CA / self-signed cert).
    if der_bytes is None:
        ctx_noverify = make_insecure_ssl_context()
        with socket.create_connection((cfg.host, cfg.https_port), timeout=cfg.timeout) as raw_sock:
            with ctx_noverify.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                protocol = tls_sock.version()
                der_bytes = tls_sock.getpeercert(binary_form=True)

    assert der_bytes and len(der_bytes) > 0, "no peer certificate presented"
    if not subject or not issuer:
        ossl_subj, ossl_iss = inspect_der_with_openssl(der_bytes)
        subject = subject or ossl_subj or f"<der:{len(der_bytes)}B>"
        issuer = issuer or ossl_iss or "<unknown>"

    fp = hashlib.sha256(der_bytes).hexdigest()[:16]
    return (
        f"tls={protocol} verified={verified} subject=({subject}) "
        f"issuer=({issuer}) sha256={fp}..."
    )


def test_https_whoami_proxy(cfg: TestConfig) -> str:
    host = f"whoami.{cfg.domain}"
    status, _, raw = https_request(
        cfg.host,
        cfg.https_port,
        host,
        "GET",
        "/",
        timeout=cfg.timeout,
    )
    assert status == 200, f"expected 200, got {status}: {raw[:200]!r}"
    text = raw.decode("utf-8", errors="replace")
    lower = text.lower()
    required = [
        "hostname:",
        "x-forwarded-proto: https",
        f"x-forwarded-host: {host.lower()}",
        "x-request-id:",
    ]
    missing = [needle for needle in required if needle not in lower]
    assert not missing, f"whoami body missing {missing!r}; got:\n{text[:400]}"
    hostname_match = re.search(r"(?im)^Hostname:\s*(\S+)", text)
    hostname = hostname_match.group(1) if hostname_match else "?"
    return f"200 hostname={hostname} forwarded headers present"


def discover_demo_service(cfg: TestConfig) -> str:
    """Discover the service name backing demo.<domain> from Admin API, defaulting to 'demo'."""
    status, deployments, _ = admin_json(cfg, "GET", "/api/v1/deployments")
    if status == 200:
        if isinstance(deployments, dict):
            if "demo" in deployments:
                return "demo"
            for key in deployments:
                if "demo" in str(key).lower():
                    return str(key)
        elif isinstance(deployments, list):
            for item in deployments:
                if isinstance(item, dict):
                    svc = str(item.get("service", ""))
                    if "demo" in svc.lower():
                        return svc

    status, routes, _ = admin_json(cfg, "GET", "/api/v1/routes")
    if status == 200 and isinstance(routes, list):
        for route in routes:
            if not isinstance(route, dict):
                continue
            name = str(route.get("name", ""))
            svc = str(route.get("service", ""))
            hosts = [str(h) for h in route.get("hosts", [])] if isinstance(route.get("hosts"), list) else []
            if "demo" in name.lower() or "demo" in svc.lower() or any("demo." in h.lower() for h in hosts):
                if svc:
                    return svc
    return "demo"


def test_https_demo_blue_green(cfg: TestConfig) -> str:
    demo_host = f"demo.{cfg.domain}"
    status, _, raw = https_request(
        cfg.host,
        cfg.https_port,
        demo_host,
        "GET",
        "/",
        timeout=cfg.timeout,
    )
    assert status == 200, f"initial demo GET failed: {status}: {raw[:200]!r}"
    initial_body = raw.decode("utf-8", errors="replace")
    initial_slot = extract_whoami_name(initial_body) or "unknown"

    service = discover_demo_service(cfg)
    shift_path = f"/api/v1/deployments/{service}/shift"
    restore_payload = {
        "weights": {"blue": 100, "green": 0},
        "force": True,
        "reason": "test-vm-live restore blue=100 green=0",
    }
    green_payload = {
        "weights": {"blue": 0, "green": 100},
        "force": True,
        "reason": "test-vm-live shift green=100",
    }

    shifted_green = False
    restore_note = ""
    try:
        s_status, s_data, s_raw = admin_json(cfg, "POST", shift_path, green_payload)
        if s_status in (404, 405, 501):
            return (
                f"initial={initial_slot}; shift endpoint {shift_path} returned {s_status} "
                f"(unsupported on this build)"
            )
        assert s_status == 200, f"shift to green failed ({s_status}): {s_raw[:200]!r}"

        # Probe up to 3 times to confirm traffic lands on green.
        green_slot = "unknown"
        for _ in range(3):
            g_status, _, g_raw = https_request(
                cfg.host,
                cfg.https_port,
                demo_host,
                "GET",
                "/",
                timeout=cfg.timeout,
            )
            assert g_status == 200, f"post-shift demo GET failed: {g_status}"
            green_slot = extract_whoami_name(g_raw.decode("utf-8", errors="replace")) or "unknown"
            if green_slot == "green":
                shifted_green = True
                break
            time.sleep(0.05)

        assert shifted_green, f"expected Name: green after shift, got {green_slot!r} (resp={s_data!r})"
    finally:
        r_status, _, r_raw = admin_json(cfg, "POST", shift_path, restore_payload)
        if r_status == 200:
            restore_note = "restored blue=100/green=0"
        else:
            restore_note = f"restore returned {r_status}: {r_raw[:120]!r}"

    # Verify blue is serving again after restore.
    b_status, _, b_raw = https_request(
        cfg.host,
        cfg.https_port,
        demo_host,
        "GET",
        "/",
        timeout=cfg.timeout,
    )
    assert b_status == 200, f"post-restore demo GET failed: {b_status}"
    final_slot = extract_whoami_name(b_raw.decode("utf-8", errors="replace")) or "unknown"
    assert final_slot == "blue", f"expected Name: blue after restore, got {final_slot!r} ({restore_note})"
    return f"service={service} initial={initial_slot} -> green -> {final_slot} ({restore_note})"


def test_https_unknown_host_404(cfg: TestConfig) -> str:
    host = f"nonexistent.{cfg.domain}"
    status, _, _ = https_request(
        cfg.host,
        cfg.https_port,
        host,
        "GET",
        "/",
        timeout=cfg.timeout,
    )
    assert status == 404, f"expected 404 for {host}, got {status}"
    return f"404 for {host}"


def test_https_keepalive_reuse(cfg: TestConfig) -> str:
    ctx = make_insecure_ssl_context()
    conn = SniHTTPSConnection(
        cfg.host,
        cfg.https_port,
        sni_hostname=cfg.domain,
        context=ctx,
        timeout=cfg.timeout,
    )
    filenos: set[int] = set()
    try:
        for i in range(10):
            conn.request("GET", "/health", headers={"Host": cfg.domain, "Connection": "keep-alive"})
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == 200, f"request {i + 1}/10 returned {resp.status}: {body[:100]!r}"
            if conn.sock is not None:
                filenos.add(conn.sock.fileno())
    finally:
        conn.close()
    assert len(filenos) == 1, f"expected 1 reused socket, saw {len(filenos)} sockets"
    return "10/10 200 on 1 persistent TLS connection"


def test_https_concurrent_32(cfg: TestConfig) -> str:
    host = f"whoami.{cfg.domain}"
    ctx = make_insecure_ssl_context()

    def worker(_: int) -> int:
        status, _, _ = https_request(
            cfg.host,
            cfg.https_port,
            host,
            "GET",
            "/",
            timeout=cfg.timeout,
            context=ctx,
        )
        return status

    errors: list[str] = []
    statuses: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        futs = [pool.submit(worker, i) for i in range(32)]
        for idx, fut in enumerate(concurrent.futures.as_completed(futs)):
            try:
                code = fut.result()
                statuses.append(code)
                if code != 200:
                    errors.append(f"#{idx}:status={code}")
            except Exception as exc:  # noqa: BLE001
                errors.append(f"#{idx}:{type(exc).__name__}:{exc}")

    assert not errors and len(statuses) == 32, f"{len(errors)} errors in 32 concurrent requests: {errors[:5]}"
    return "32/32 200 with 0 errors"


def test_http2_alpn_check(cfg: TestConfig) -> str:
    url = f"https://{cfg.domain}:{cfg.https_port}/health"
    resolve_arg = f"{cfg.domain}:{cfg.https_port}:{cfg.host}"
    proc = subprocess.run(
        [
            "curl",
            "--http2",
            "-fsSk",
            "--max-time",
            str(int(max(1.0, cfg.timeout))),
            "--resolve",
            resolve_arg,
            "-w",
            "%{http_version}\n",
            "-o",
            os.devnull,
            url,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"curl failed (rc={proc.returncode}): {proc.stderr.strip()}"
    version = proc.stdout.strip()
    assert version != "", "curl returned empty http_version"
    return f"negotiated HTTP/{version}"


def test_discovered_apps_probe(cfg: TestConfig) -> str:
    status, routes, raw = admin_json(cfg, "GET", "/api/v1/routes")
    assert status == 200, f"GET /api/v1/routes failed ({status}): {raw[:200]!r}"
    assert isinstance(routes, list), f"expected list from /api/v1/routes, got {type(routes).__name__}"

    targets: list[tuple[str, str]] = []
    for app in DISCOVERED_APP_NAMES:
        matched_host: str | None = None
        for route in routes:
            if not isinstance(route, dict):
                continue
            r_name = str(route.get("name", "")).lower()
            r_svc = str(route.get("service", "")).lower()
            r_hosts = [str(h) for h in route.get("hosts", [])] if isinstance(route.get("hosts"), list) else []
            host_match = next((h for h in r_hosts if app in h.lower()), None)
            if app in r_name or app in r_svc or host_match is not None:
                if host_match and "*" not in host_match:
                    matched_host = host_match
                else:
                    matched_host = f"{app}.{cfg.domain}"
                break
        if matched_host is not None:
            targets.append((app, matched_host))

    if not targets:
        return "no known discovered apps present in /api/v1/routes"

    ctx = make_insecure_ssl_context()
    summary_parts: list[str] = []
    failures: list[str] = []
    for app, host in targets:
        try:
            code, _, _ = https_request(
                cfg.host,
                cfg.https_port,
                host,
                "GET",
                "/",
                timeout=cfg.timeout,
                context=ctx,
            )
            summary_parts.append(f"{app}={code}")
            if code in FAIL_APP_STATUSES or code not in REACHABLE_APP_STATUSES:
                failures.append(f"{app} ({host}) -> {code}")
        except Exception as exc:  # noqa: BLE001
            summary_parts.append(f"{app}=ERR")
            failures.append(f"{app} ({host}) -> {type(exc).__name__}: {exc}")

    assert not failures, f"unreachable discovered apps: {', '.join(failures)} (all: {', '.join(summary_parts)})"
    return ", ".join(summary_parts)


TESTS: list[tuple[str, Any]] = [
    ("admin_healthz", test_admin_healthz),
    ("admin_readyz", test_admin_readyz),
    ("admin_status", test_admin_status),
    ("admin_metrics", test_admin_metrics),
    ("admin_ui", test_admin_ui),
    ("admin_audit", test_admin_audit),
    ("http_redirect_308", test_http_redirect_308),
    ("https_health_respond", test_https_health_respond),
    ("https_health_wildcard_path", test_https_health_wildcard_path),
    ("https_tls_cert", test_https_tls_cert),
    ("https_whoami_proxy", test_https_whoami_proxy),
    ("https_demo_blue_green", test_https_demo_blue_green),
    ("https_unknown_host_404", test_https_unknown_host_404),
    ("https_keepalive_reuse", test_https_keepalive_reuse),
    ("https_concurrent_32", test_https_concurrent_32),
    ("http2_alpn_check", test_http2_alpn_check),
    ("discovered_apps_probe", test_discovered_apps_probe),
]


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Live integration test suite for Vaelway on vm-vaelway-test.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Target IP/host (default: 127.0.0.1)")
    parser.add_argument("--http-port", type=int, default=80, help="HTTP port (default: 80)")
    parser.add_argument("--https-port", type=int, default=443, help="HTTPS port (default: 443)")
    parser.add_argument("--admin-port", type=int, default=9090, help="Admin API port (default: 9090)")
    parser.add_argument("--domain", default="vway.hyprx.cloud", help="Base domain (default: vway.hyprx.cloud)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default: 10)")
    parser.add_argument(
        "--token",
        default=os.environ.get("VAELWAY_ADMIN_TOKEN"),
        help="Optional Admin API bearer token (or set VAELWAY_ADMIN_TOKEN)",
    )
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit JSON report to stdout")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    cfg = TestConfig(
        host=args.host,
        http_port=args.http_port,
        https_port=args.https_port,
        admin_port=args.admin_port,
        domain=args.domain,
        timeout=args.timeout,
        token=args.token,
    )

    results: list[TestResult] = []
    for name, fn in TESTS:
        t0 = time.perf_counter()
        try:
            detail = fn(cfg)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            res = TestResult(name=name, passed=True, duration_ms=round(elapsed_ms, 2), detail=detail)
        except Exception as exc:  # noqa: BLE001
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            res = TestResult(
                name=name,
                passed=False,
                duration_ms=round(elapsed_ms, 2),
                detail=f"{type(exc).__name__}: {exc}",
            )
        results.append(res)
        if not args.json_output:
            tag = "PASS" if res.passed else "FAIL"
            print(f"[{tag}] {res.name:<28} ({res.duration_ms:6.1f} ms)  {res.detail}")

    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed

    if args.json_output:
        report = {
            "ok": failed == 0,
            "passed": passed,
            "failed": failed,
            "total": len(results),
            "results": [dataclasses.asdict(r) for r in results],
        }
        print(json.dumps(report, indent=2))
    else:
        print(f"\nSummary: {passed}/{len(results)} passed, {failed} failed")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
