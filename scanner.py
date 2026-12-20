#!/usr/bin/env python3
"""
A small, defensive TCP port scanner written with the Python standard library.

The scanner performs ordinary TCP connect() checks against a single host.
It is intended for learning how TCP services respond and for auditing systems
you own or have explicit permission to test.

Only scan systems you own or have permission to test.
"""

from __future__ import annotations

import argparse
import errno
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Sequence

__version__ = "1.0.1"

ETHICS_NOTE = (
    "Only scan systems you own or have explicit permission to test. "
    "Unauthorised port scanning can be disruptive and may be illegal."
)

# A practical starter set of well-known TCP services. This is deliberately
# small: it is a learning/auditing aid, not a replacement for a full scanner.
COMMON_PORTS: tuple[int, ...] = (
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    53,    # DNS (TCP)
    80,    # HTTP
    110,   # POP3
    143,   # IMAP
    443,   # HTTPS
    445,   # SMB
    993,   # IMAPS
    995,   # POP3S
    1723,  # PPTP
    3306,  # MySQL
    3389,  # RDP
    5432,  # PostgreSQL
    5900,  # VNC
    8080,  # HTTP alternate
    8443,  # HTTPS alternate
)

MIN_PORT = 1
MAX_PORT = 65535
MAX_WORKERS = 500
BANNER_BYTES = 1024
BANNER_MAX_CHARS = 200


@dataclass(frozen=True)
class ScanResult:
    """The result of probing one TCP port."""

    port: int
    state: str  # "open", "closed", "filtered", or "error"
    service: str
    latency_ms: float | None = None
    banner: str | None = None
    detail: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serialisable dictionary for this result."""
        return asdict(self)


class ScanError(ValueError):
    """Raised for invalid user input such as a bad host or port list."""


def parse_ports(specification: str) -> list[int]:
    """
    Parse a port specification into a sorted list of unique ports.

    Accepted forms:
        "common"       -> the built-in COMMON_PORTS set
        "80"           -> a single port
        "22,80,443"    -> a comma-separated list
        "8000-8010"    -> an inclusive range
        "22,80,8000-8002" -> a mixture of the above

    Raises:
        ScanError: if the specification is empty, malformed, or contains a
            port outside 1-65535.
    """
    text = specification.strip().lower()
    if not text:
        raise ScanError("port specification must not be empty")
    if text == "common":
        return list(COMMON_PORTS)

    ports: set[int] = set()
    for raw_part in text.split(","):
        part = raw_part.strip()
        if not part:
            raise ScanError(f"empty item in port list: {specification!r}")

        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2:
                raise ScanError(f"invalid port range: {part!r}")
            start = _parse_single_port(pieces[0], specification)
            end = _parse_single_port(pieces[1], specification)
            if start > end:
                raise ScanError(
                    f"invalid port range {part!r}: start must not exceed end"
                )
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_single_port(part, specification))

    return sorted(ports)


def _parse_single_port(value: str, specification: str) -> int:
    """Parse and validate one port number from a specification."""
    value = value.strip()
    if not value.isdigit():
        raise ScanError(f"invalid port {value!r} in {specification!r}")
    port = int(value)
    if not MIN_PORT <= port <= MAX_PORT:
        raise ScanError(
            f"port {port} is out of range; ports must be {MIN_PORT}-{MAX_PORT}"
        )
    return port


def resolve_host(host: str) -> str:
    """
    Resolve a hostname or IP address to an IP address string.

    IPv4 results are preferred so the output is stable on dual-stack hosts.

    Raises:
        ScanError: if the host cannot be resolved.
    """
    host = host.strip()
    if not host:
        raise ScanError("host must not be empty")

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanError(f"could not resolve host {host!r}: {exc}") from exc
    except UnicodeError as exc:  # e.g. an invalid internationalised name
        raise ScanError(f"invalid host {host!r}: {exc}") from exc

    if not infos:
        raise ScanError(f"could not resolve host {host!r}: no addresses found")

    for family, _type, _proto, _canonname, sockaddr in infos:
        if family == socket.AF_INET:
            return str(sockaddr[0])
    return str(infos[0][4][0])


def service_name(port: int) -> str:
    """Return the well-known service name for a port, or 'unknown'."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def _clean_banner(raw: bytes) -> str | None:
    """Decode and tidy a banner so it is safe to print on one line."""
    if not raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    # Collapse whitespace/control characters into single spaces.
    cleaned = " ".join(text.split())
    if not cleaned:
        return None
    if len(cleaned) > BANNER_MAX_CHARS:
        cleaned = cleaned[: BANNER_MAX_CHARS - 3].rstrip() + "..."
    return cleaned


def _grab_banner(sock: socket.socket, timeout: float) -> str | None:
    """
    Try to read a service banner from an already-connected socket.

    This is passive: nothing is sent. Services that wait for the client to
    speak first (such as HTTP) will usually return no banner.
    """
    try:
        sock.settimeout(timeout)
        return _clean_banner(sock.recv(BANNER_BYTES))
    except OSError:
        return None


def scan_port(
    ip_address: str,
    port: int,
    timeout: float = 1.0,
    grab_banner: bool = False,
) -> ScanResult:
    """
    Probe one TCP port with a normal connect() call.

    State meanings (a connect scan has real limits, so be honest about them):
        open     - the connection completed; something accepted it.
        closed   - the host actively refused the connection (RST), which
                   normally means no service is listening on that port.
        filtered - no usable response arrived within the timeout. A firewall
                   may be dropping the traffic, the host may be slow, or the
                   packets may simply have been lost. A connect scan cannot
                   distinguish these cases.
        error    - the probe failed for another reason; see ``detail``.
    """
    service = service_name(port)
    family = socket.AF_INET6 if ":" in ip_address else socket.AF_INET
    started = time.perf_counter()

    # Use connect() rather than connect_ex(): with a timeout set, Windows
    # connect_ex() returns WSAEWOULDBLOCK for in-progress connections
    # instead of waiting, which misreports closed ports as errors.
    # connect() waits for the outcome on every platform and raises.
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip_address, port))
            latency_ms = round((time.perf_counter() - started) * 1000, 2)
            banner = _grab_banner(sock, timeout) if grab_banner else None
            return ScanResult(
                port=port,
                state="open",
                service=service,
                latency_ms=latency_ms,
                banner=banner,
            )
    except ConnectionRefusedError:
        return ScanResult(
            port=port,
            state="closed",
            service=service,
            latency_ms=round((time.perf_counter() - started) * 1000, 2),
        )
    except (socket.timeout, TimeoutError):
        return ScanResult(
            port=port,
            state="filtered",
            service=service,
            detail=f"no response within {timeout:g}s",
        )
    except OSError as exc:
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        # Windows WSA error codes: 10061 refused, 10060 timed out,
        # 10065 host unreachable, 10051 network unreachable.
        if exc.errno in {errno.ECONNREFUSED, 10061}:
            return ScanResult(port=port, state="closed", service=service,
                              latency_ms=latency_ms)
        if exc.errno in {errno.ETIMEDOUT, errno.EHOSTUNREACH,
                         errno.ENETUNREACH, errno.EACCES, errno.EPERM,
                         10060, 10065, 10051}:
            return ScanResult(
                port=port, state="filtered", service=service,
                latency_ms=latency_ms,
                detail=errno.errorcode.get(exc.errno, str(exc.errno)),
            )
        return ScanResult(port=port, state="error", service=service,
                          latency_ms=latency_ms, detail=str(exc))


def scan_ports(
    ip_address: str,
    ports: Iterable[int],
    timeout: float = 1.0,
    workers: int = 50,
    grab_banner: bool = False,
) -> list[ScanResult]:
    """Scan many ports concurrently and return results sorted by port."""
    port_list = list(ports)
    if not port_list:
        return []

    worker_count = max(1, min(workers, MAX_WORKERS, len(port_list)))
    results: list[ScanResult] = []

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {
            executor.submit(scan_port, ip_address, port, timeout, grab_banner): port
            for port in port_list
        }
        for future in as_completed(futures):
            results.append(future.result())

    return sorted(results, key=lambda result: result.port)


def format_results(
    host: str,
    ip_address: str,
    results: Sequence[ScanResult],
    elapsed_seconds: float,
) -> str:
    """Format scan results as a readable table plus a short summary."""
    lines = [
        f"Scan report for {host} ({ip_address})",
        f"{'PORT':<10}{'STATE':<12}{'SERVICE':<16}BANNER / DETAIL",
        "-" * 72,
    ]

    for result in results:
        extra = result.banner or result.detail or ""
        lines.append(
            f"{result.port:<10}{result.state:<12}{result.service:<16}{extra}".rstrip()
        )

    counts = {
        state: sum(1 for result in results if result.state == state)
        for state in ("open", "closed", "filtered", "error")
    }
    summary = ", ".join(
        f"{count} {state}" for state, count in counts.items() if count
    )
    lines.append("-" * 72)
    lines.append(
        f"Scanned {len(results)} port(s) in {elapsed_seconds:.2f}s: {summary}."
    )
    if counts["filtered"]:
        lines.append(
            "Note: 'filtered' means no response arrived within the timeout; "
            "a firewall, a slow host, or packet loss can all look the same "
            "to a TCP connect scan."
        )
    return "\n".join(lines)


def build_report(
    host: str,
    ip_address: str,
    results: Sequence[ScanResult],
    elapsed_seconds: float,
) -> dict[str, object]:
    """Build the JSON report structure for a completed scan."""
    return {
        "host": host,
        "ip_address": ip_address,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "ports_scanned": len(results),
        "results": [result.to_dict() for result in results],
    }


def _positive_float(value: str) -> float:
    """argparse type: a timeout greater than zero."""
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("timeout must be greater than 0")
    return number


def _worker_count(value: str) -> int:
    """argparse type: a worker count between 1 and MAX_WORKERS."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from None
    if not 1 <= number <= MAX_WORKERS:
        raise argparse.ArgumentTypeError(
            f"workers must be between 1 and {MAX_WORKERS}"
        )
    return number


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description=(
            "Scan TCP ports on a single host using ordinary connect() checks. "
            "Useful for learning networking and auditing your own systems."
        ),
        epilog=(
            f"Safety: {ETHICS_NOTE}\n\n"
            "Examples:\n"
            "  python3 scanner.py 127.0.0.1\n"
            "  python3 scanner.py localhost -p 22,80,443 --banner\n"
            "  python3 scanner.py example.com -p 8000-8010 --timeout 0.5\n"
            "  python3 scanner.py 127.0.0.1 -p common --json results.json\n"
            "  python3 scanner.py 127.0.0.1 -p 80 --json -"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("host", help="hostname or IP address to scan")
    parser.add_argument(
        "-p",
        "--ports",
        default="common",
        metavar="PORTS",
        help=(
            "ports to scan: 'common' (default), a single port, a comma list "
            "such as 22,80,443, a range such as 8000-8010, or a mixture"
        ),
    )
    parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=1.0,
        metavar="SECONDS",
        help="connection timeout per port in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--workers",
        type=_worker_count,
        default=50,
        metavar="N",
        help=f"number of concurrent workers, 1-{MAX_WORKERS} (default: 50)",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="try to read a service banner from each open port (passive; "
        "nothing is sent)",
    )
    parser.add_argument(
        "--json",
        nargs="?",
        const="-",
        default=None,
        metavar="FILE",
        help="also write JSON results to FILE, or print JSON to stdout if "
        "FILE is '-' or omitted after --json",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        ip_address = resolve_host(args.host)
    except ScanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    started = time.perf_counter()
    try:
        results = scan_ports(
            ip_address,
            ports,
            timeout=args.timeout,
            workers=args.workers,
            grab_banner=args.banner,
        )
    except KeyboardInterrupt:
        print("\nScan interrupted.", file=sys.stderr)
        return 130
    elapsed = time.perf_counter() - started

    report = build_report(args.host, ip_address, results, elapsed)

    if args.json == "-":
        print(json.dumps(report, indent=2))
    else:
        print(format_results(args.host, ip_address, results, elapsed))
        if args.json is not None:
            output_path = Path(args.json)
            try:
                output_path.write_text(
                    json.dumps(report, indent=2) + "\n", encoding="utf-8"
                )
            except OSError as exc:
                print(
                    f"error: could not write JSON to {output_path}: {exc}",
                    file=sys.stderr,
                )
                return 1
            print(f"JSON results written to {output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
