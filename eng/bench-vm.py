#!/usr/bin/env python3
"""Repeatable HTTP/HTTPS benchmark suite for Vaelway on vm-vaelway-test.

Zero third-party dependencies (Python 3.11+ stdlib only).
Uses ThreadPoolExecutor with persistent HTTP/HTTPS connections (and a dedicated
fresh-TLS-handshake scenario) to benchmark Admin API, HTTP redirect, HTTPS
respond, HTTPS reverse-proxy, and TLS handshakes against loopback (127.0.0.1).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import datetime
import http.client
import json
import math
import pathlib
import platform
import socket
import ssl
import sys
import threading
import time
from typing import Any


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


@dataclasses.dataclass(frozen=True)
class Scenario:
    name: str
    concurrency: int
    scheme: str  # "http" or "https"
    port: int
    path: str
    host_header: str | None
    sni_hostname: str | None
    keep_alive: bool
    expected_status: int


@dataclasses.dataclass
class ScenarioResult:
    name: str
    concurrency: int
    keep_alive: bool
    duration_s: float
    requests: int
    errors: int
    rps: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float


def percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile on a pre-sorted list of floats."""
    if not sorted_values:
        return 0.0
    n = len(sorted_values)
    if n == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return sorted_values[lo]
    frac = rank - lo
    return sorted_values[lo] + frac * (sorted_values[hi] - sorted_values[lo])


def open_connection(
    connect_host: str,
    scenario: Scenario,
    ssl_ctx: ssl.SSLContext,
    timeout: float,
) -> http.client.HTTPConnection:
    if scenario.scheme == "https":
        assert scenario.sni_hostname is not None
        return SniHTTPSConnection(
            connect_host,
            scenario.port,
            sni_hostname=scenario.sni_hostname,
            context=ssl_ctx,
            timeout=timeout,
        )
    return http.client.HTTPConnection(connect_host, port=scenario.port, timeout=timeout)


def run_scenario(
    connect_host: str,
    scenario: Scenario,
    *,
    warmup_s: float,
    duration_s: float,
    timeout: float,
) -> ScenarioResult:
    ssl_ctx = make_insecure_ssl_context()
    headers: dict[str, str] = {}
    if scenario.host_header:
        headers["Host"] = scenario.host_header
    headers["Connection"] = "keep-alive" if scenario.keep_alive else "close"

    barrier = threading.Barrier(scenario.concurrency)
    start_holder: list[float] = [0.0]

    def worker(worker_id: int) -> tuple[list[float], int]:
        latencies_ms: list[float] = []
        errors = 0
        conn: http.client.HTTPConnection | None = None

        try:
            barrier.wait()
            if worker_id == 0:
                start_holder[0] = time.perf_counter()
            barrier.wait()

            t_start = start_holder[0]
            t_measure_start = t_start + warmup_s
            t_end = t_measure_start + duration_s

            while True:
                now = time.perf_counter()
                if now >= t_end:
                    break
                measuring = now >= t_measure_start

                req_t0 = time.perf_counter()
                try:
                    if not scenario.keep_alive:
                        conn = open_connection(connect_host, scenario, ssl_ctx, timeout)
                    elif conn is None:
                        conn = open_connection(connect_host, scenario, ssl_ctx, timeout)

                    conn.request("GET", scenario.path, headers=headers)
                    resp = conn.getresponse()
                    resp.read()
                    req_dt_ms = (time.perf_counter() - req_t0) * 1000.0

                    if not scenario.keep_alive or resp.will_close:
                        conn.close()
                        conn = None

                    if measuring:
                        if resp.status == scenario.expected_status:
                            latencies_ms.append(req_dt_ms)
                        else:
                            errors += 1
                except Exception:  # noqa: BLE001
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:  # noqa: BLE001
                            pass
                        conn = None
                    if measuring:
                        errors += 1
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass

        return latencies_ms, errors

    all_latencies: list[float] = []
    total_errors = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=scenario.concurrency) as pool:
        futures = [pool.submit(worker, i) for i in range(scenario.concurrency)]
        for fut in futures:
            lats, errs = fut.result()
            all_latencies.extend(lats)
            total_errors += errs

    all_latencies.sort()
    total_requests = len(all_latencies)
    rps = total_requests / duration_s if duration_s > 0 else 0.0

    return ScenarioResult(
        name=scenario.name,
        concurrency=scenario.concurrency,
        keep_alive=scenario.keep_alive,
        duration_s=round(duration_s, 3),
        requests=total_requests,
        errors=total_errors,
        rps=round(rps, 2),
        p50_ms=round(percentile(all_latencies, 50.0), 3),
        p95_ms=round(percentile(all_latencies, 95.0), 3),
        p99_ms=round(percentile(all_latencies, 99.0), 3),
        max_ms=round(all_latencies[-1], 3) if all_latencies else 0.0,
    )


def build_scenarios(
    *,
    http_port: int,
    https_port: int,
    admin_port: int,
    domain: str,
) -> list[Scenario]:
    whoami_host = f"whoami.{domain}"
    return [
        Scenario(
            name="admin_healthz_c1",
            concurrency=1,
            scheme="http",
            port=admin_port,
            path="/healthz",
            host_header=None,
            sni_hostname=None,
            keep_alive=True,
            expected_status=200,
        ),
        Scenario(
            name="admin_healthz_c16",
            concurrency=16,
            scheme="http",
            port=admin_port,
            path="/healthz",
            host_header=None,
            sni_hostname=None,
            keep_alive=True,
            expected_status=200,
        ),
        Scenario(
            name="http_redirect_c16",
            concurrency=16,
            scheme="http",
            port=http_port,
            path="/health",
            host_header=domain,
            sni_hostname=None,
            keep_alive=True,
            expected_status=308,
        ),
        Scenario(
            name="https_respond_c1",
            concurrency=1,
            scheme="https",
            port=https_port,
            path="/health",
            host_header=domain,
            sni_hostname=domain,
            keep_alive=True,
            expected_status=200,
        ),
        Scenario(
            name="https_respond_c16",
            concurrency=16,
            scheme="https",
            port=https_port,
            path="/health",
            host_header=domain,
            sni_hostname=domain,
            keep_alive=True,
            expected_status=200,
        ),
        Scenario(
            name="https_proxy_whoami_c1",
            concurrency=1,
            scheme="https",
            port=https_port,
            path="/",
            host_header=whoami_host,
            sni_hostname=whoami_host,
            keep_alive=True,
            expected_status=200,
        ),
        Scenario(
            name="https_proxy_whoami_c16",
            concurrency=16,
            scheme="https",
            port=https_port,
            path="/",
            host_header=whoami_host,
            sni_hostname=whoami_host,
            keep_alive=True,
            expected_status=200,
        ),
        Scenario(
            name="https_tls_handshake_c8",
            concurrency=8,
            scheme="https",
            port=https_port,
            path="/health",
            host_header=domain,
            sni_hostname=domain,
            keep_alive=False,
            expected_status=200,
        ),
    ]


def format_markdown_table(label: str, duration_s: float, warmup_s: float, results: list[ScenarioResult]) -> str:
    lines = [
        f"## Vaelway Benchmark (`{label}`, duration={duration_s:.1f}s, warmup={warmup_s:.1f}s)",
        "",
        "| Scenario | Concurrency | Requests | Errors | RPS | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in results:
        lines.append(
            f"| `{r.name}` | {r.concurrency} | {r.requests} | {r.errors} | "
            f"{r.rps:.1f} | {r.p50_ms:.2f} | {r.p95_ms:.2f} | {r.p99_ms:.2f} | {r.max_ms:.2f} |"
        )
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Repeatable HTTP/HTTPS benchmark script for Vaelway on vm-vaelway-test.",
    )
    parser.add_argument("--label", default="vaelway", help="Benchmark run label (e.g. blood or rust)")
    parser.add_argument("--duration", type=float, default=5.0, help="Measurement duration per scenario in seconds (default: 5)")
    parser.add_argument("--warmup", type=float, default=0.5, help="Warmup duration per scenario in seconds (default: 0.5)")
    parser.add_argument("--json", dest="json_path", default=None, help="Optional path to write full JSON output")
    parser.add_argument("--host", default="127.0.0.1", help="Target IP/host (default: 127.0.0.1)")
    parser.add_argument("--http-port", type=int, default=80, help="HTTP port (default: 80)")
    parser.add_argument("--https-port", type=int, default=443, help="HTTPS port (default: 443)")
    parser.add_argument("--admin-port", type=int, default=9090, help="Admin API port (default: 9090)")
    parser.add_argument("--domain", default="vway.hyprx.cloud", help="Base domain (default: vway.hyprx.cloud)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default: 10)")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    scenarios = build_scenarios(
        http_port=args.http_port,
        https_port=args.https_port,
        admin_port=args.admin_port,
        domain=args.domain,
    )

    results: list[ScenarioResult] = []
    for scenario in scenarios:
        res = run_scenario(
            args.host,
            scenario,
            warmup_s=args.warmup,
            duration_s=args.duration,
            timeout=args.timeout,
        )
        results.append(res)

    print(format_markdown_table(args.label, args.duration, args.warmup, results))

    if args.json_path:
        payload: dict[str, Any] = {
            "label": args.label,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "host": args.host,
            "domain": args.domain,
            "duration_s": args.duration,
            "warmup_s": args.warmup,
            "python_version": platform.python_version(),
            "scenarios": [dataclasses.asdict(r) for r in results],
        }
        out_path = pathlib.Path(args.json_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
