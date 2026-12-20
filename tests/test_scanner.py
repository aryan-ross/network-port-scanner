"""Unit tests for scanner.py. Run with: python3 -m unittest discover -v"""

from __future__ import annotations

import json
import socket
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import scanner  # noqa: E402


class ParsePortsTests(unittest.TestCase):
    def test_single_port(self) -> None:
        self.assertEqual(scanner.parse_ports("80"), [80])

    def test_comma_list_is_sorted_and_deduplicated(self) -> None:
        self.assertEqual(scanner.parse_ports("443,22,80,22"), [22, 80, 443])

    def test_range_is_inclusive(self) -> None:
        self.assertEqual(scanner.parse_ports("8000-8003"), [8000, 8001, 8002, 8003])

    def test_mixed_list_and_range(self) -> None:
        self.assertEqual(
            scanner.parse_ports("22, 80, 9000-9001"), [22, 80, 9000, 9001]
        )

    def test_common_ports(self) -> None:
        ports = scanner.parse_ports("common")
        self.assertEqual(ports, list(scanner.COMMON_PORTS))
        self.assertIn(22, ports)
        self.assertIn(443, ports)

    def test_common_is_case_insensitive(self) -> None:
        self.assertEqual(scanner.parse_ports("COMMON"), list(scanner.COMMON_PORTS))

    def test_invalid_specifications_raise(self) -> None:
        for spec in ("", "abc", "80,", "0", "65536", "9000-8000", "80-http", "-1"):
            with self.subTest(spec=spec):
                with self.assertRaises(scanner.ScanError):
                    scanner.parse_ports(spec)


class ResolveHostTests(unittest.TestCase):
    def test_localhost_resolves(self) -> None:
        self.assertIn(scanner.resolve_host("localhost"), {"127.0.0.1", "::1"})

    def test_ip_address_resolves_to_itself(self) -> None:
        self.assertEqual(scanner.resolve_host("127.0.0.1"), "127.0.0.1")

    def test_unresolvable_host_raises_scan_error(self) -> None:
        with patch.object(
            scanner.socket,
            "getaddrinfo",
            side_effect=socket.gaierror("name unknown"),
        ):
            with self.assertRaises(scanner.ScanError):
                scanner.resolve_host("no-such-host.invalid")


class LocalServer:
    """A tiny TCP server on localhost that sends a banner, for scan tests."""

    def __init__(self, banner: bytes = b"SSH-2.0-TestServer\r\n") -> None:
        self.banner = banner
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(5)
        self._socket.settimeout(0.2)
        self.port: int = self._socket.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _address = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with connection:
                try:
                    connection.sendall(self.banner)
                except OSError:
                    pass

    def __enter__(self) -> "LocalServer":
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        self._stop.set()
        self._socket.close()
        self._thread.join(timeout=2)


def unused_local_port() -> int:
    """Return a localhost port that was free a moment ago (so, closed)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class ScanTests(unittest.TestCase):
    def test_open_port_with_banner(self) -> None:
        with LocalServer() as server:
            result = scanner.scan_port(
                "127.0.0.1", server.port, timeout=2.0, grab_banner=True
            )
        self.assertEqual(result.state, "open")
        self.assertEqual(result.port, server.port)
        self.assertIsNotNone(result.banner)
        assert result.banner is not None  # for type checkers
        self.assertIn("TestServer", result.banner)

    def test_closed_port(self) -> None:
        result = scanner.scan_port("127.0.0.1", unused_local_port(), timeout=2.0)
        self.assertEqual(result.state, "closed")

    def test_scan_ports_sorts_results(self) -> None:
        with LocalServer() as server:
            closed = unused_local_port()
            results = scanner.scan_ports(
                "127.0.0.1",
                [server.port, closed],
                timeout=2.0,
                workers=2,
                grab_banner=True,
            )
        self.assertEqual([r.port for r in results], sorted([server.port, closed]))
        states = {r.port: r.state for r in results}
        self.assertEqual(states[server.port], "open")
        self.assertEqual(states[closed], "closed")

    def test_result_serialises_to_json(self) -> None:
        result = scanner.ScanResult(
            port=22, state="open", service="ssh", latency_ms=1.5, banner="SSH-2.0-x"
        )
        decoded = json.loads(json.dumps(result.to_dict()))
        self.assertEqual(decoded["port"], 22)
        self.assertEqual(decoded["state"], "open")
        self.assertEqual(decoded["banner"], "SSH-2.0-x")

    def test_service_name_for_known_and_unknown_ports(self) -> None:
        self.assertEqual(scanner.service_name(22), "ssh")
        self.assertEqual(scanner.service_name(80), "http")


if __name__ == "__main__":
    unittest.main()
