# Network Port Scanner

A small, defensive TCP port scanner written in pure Python (standard library
only). It checks which TCP ports on a host accept connections, optionally
reads service banners, and can export results as JSON.

Built as a learning project in computer networking and cybersecurity.

> **Safety first:** Only scan systems you own or have explicit permission to
> test. Unauthorised port scanning can be disruptive and may be illegal. This
> tool performs ordinary TCP `connect()` checks and sends no exploit traffic,
> but that does not make scanning other people's systems acceptable.

## Features

- Scan a hostname or IP address (hostnames are resolved automatically)
- Flexible port selection:
  - a single port, e.g. `80`
  - a comma-separated list, e.g. `22,80,443`
  - an inclusive range, e.g. `8000-8010`
  - a built-in set of common ports with `-p common` (the default)
- Concurrent scanning with configurable worker count and per-port timeout
- Optional passive banner grabbing from open ports (nothing is sent)
- Human-readable table output, plus optional JSON output to a file or stdout
- Honest result states: `open`, `closed`, `filtered`, and `error`
  (see [How it works](#how-it-works) for what these can and cannot tell you)
- No external dependencies — Python 3.10+ standard library only

## Requirements

- Python 3.10 or newer
- No packages to install

## Installation

```bash
git clone https://github.com/aryan-ross/network-port-scanner.git
cd network-port-scanner
```

That's it. Run the scanner directly with Python:

```bash
python3 scanner.py --help
```

## Usage

Scan the built-in common ports on your own machine:

```bash
python3 scanner.py 127.0.0.1
```

Scan specific ports on a host you own, with banner grabbing:

```bash
python3 scanner.py localhost -p 22,80,443 --banner
```

Scan a range with a shorter timeout and more workers:

```bash
python3 scanner.py 192.168.1.10 -p 8000-8010 --timeout 0.5 --workers 100
```

Save results as JSON, or print JSON to stdout for piping into other tools:

```bash
python3 scanner.py 127.0.0.1 -p common --json results.json
python3 scanner.py 127.0.0.1 -p 80 --json -
```

### Options

| Option | Description |
| --- | --- |
| `host` | Hostname or IP address to scan (required) |
| `-p`, `--ports` | `common` (default), a single port, a comma list, a range, or a mixture |
| `--timeout` | Connection timeout per port in seconds (default: `1.0`) |
| `--workers` | Number of concurrent workers, 1–500 (default: `50`) |
| `--banner` | Try to read a service banner from each open port |
| `--json [FILE]` | Write JSON results to `FILE`, or to stdout if `FILE` is `-` or omitted |
| `--version` | Show the version and exit |

### Sample output

Scanning a local machine with an SSH server running:

```text
$ python3 scanner.py 127.0.0.1 -p 22,80,443 --banner
Scan report for 127.0.0.1 (127.0.0.1)
PORT      STATE       SERVICE         BANNER / DETAIL
------------------------------------------------------------------------
22        open        ssh             SSH-2.0-OpenSSH_9.6
80        closed      http
443       closed      https
------------------------------------------------------------------------
Scanned 3 port(s) in 0.01s: 1 open, 2 closed.
```

Your output will differ depending on which services are actually running.

## Real-world test: Windows laptop

A scan of the author's own Windows laptop (`python scanner.py 127.0.0.1`,
20 December 2026) found 2 open ports and 17 filtered:

```text
Scan report for 127.0.0.1 (127.0.0.1)
PORT      STATE       SERVICE         BANNER / DETAIL
------------------------------------------------------------------------
21        filtered    ftp             no response within 1s
22        filtered    ssh             no response within 1s
23        filtered    telnet          no response within 1s
25        filtered    smtp            no response within 1s
53        filtered    domain          no response within 1s
80        filtered    http            no response within 1s
110       filtered    pop3            no response within 1s
143       filtered    imap            no response within 1s
443       filtered    https           no response within 1s
445       open        microsoft-ds
993       filtered    imaps           no response within 1s
995       filtered    pop3s           no response within 1s
1723      filtered    pptp            no response within 1s
3306      open        unknown
3389      filtered    ms-wbt-server   no response within 1s
5432      filtered    unknown         no response within 1s
5900      filtered    unknown         no response within 1s
8080      filtered    unknown         no response within 1s
8443      filtered    unknown         no response within 1s
------------------------------------------------------------------------
Scanned 19 port(s) in 1.04s: 2 open, 17 filtered.
```

Port 445 is Windows file sharing (SMB) and 3306 is a local MySQL server.
The filtered ports are Windows Firewall silently dropping connection
attempts instead of refusing them — a good default security posture.

This test also caught a real bug: v1.0.0 used `connect_ex()`, which on
Windows with a timeout returns `WSAEWOULDBLOCK` instead of waiting, so
closed ports were misreported as errors. Fixed in v1.0.1 by switching to
`connect()`, which waits for the outcome on every platform.

## How it works

For each port, the scanner opens a normal TCP socket and calls `connect()`
(the same thing a browser or SSH client does), with a timeout. Many ports are
probed at the same time using a thread pool, since the work is mostly waiting
on the network.

Result states, and their limits:

- **open** — the connection completed, so something accepted it.
- **closed** — the host actively refused the connection, which normally means
  no service is listening on that port.
- **filtered** — no usable response arrived within the timeout. A firewall
  dropping packets, a slow or overloaded host, and plain packet loss all look
  identical to a TCP connect scan, so this tool reports them honestly as one
  state instead of pretending to know which it was.
- **error** — the probe failed for another reason, shown in the output.

Banner grabbing is passive: after connecting, the scanner briefly listens for
the service to introduce itself (SSH and many mail servers do this). Services
that wait for the client to speak first, such as HTTP, usually return no
banner — that is expected, not a failure.

This is a learning tool, not a replacement for established scanners such as
Nmap, which use raw packets and far more sophisticated probing techniques.

## Project structure

```text
network-port-scanner/
├── scanner.py            # The complete CLI scanner
├── tests/
│   ├── __init__.py
│   └── test_scanner.py   # unittest test suite
├── README.md
├── LICENSE
└── .gitignore
```

## Running the tests

The tests use only the standard library `unittest` framework and include a
real scan against a local test server socket on localhost:

```bash
python3 -m unittest discover -v
```

## Roadmap ideas

- [ ] UDP scanning (with clear notes on why UDP results are ambiguous)
- [ ] Optional HTTP request probe so web servers return a banner
- [ ] Scan multiple hosts from a file
- [ ] CSV output alongside JSON
- [ ] Service/version hints based on banner patterns

## Author

**Aryan Patil** — third-year B.Tech EXTC student interested in cybersecurity
and computer networking.

- GitHub: [github.com/aryan-ross](https://github.com/aryan-ross)
- LinkedIn: [linkedin.com/in/aryan-patil-1b1b66444](https://www.linkedin.com/in/aryan-patil-1b1b66444/)

Built as a learning project in computer networking and cybersecurity.

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for
details.
