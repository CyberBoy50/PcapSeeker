# PcapSeeker

Zero-dependency pcap / pcapng security analyzer for machines where
Wireshark/tshark is not available. Hand-written struct-based parser —
Python 3.10+ standard library only, nothing to install.

> **AUTHORIZED USE ONLY** — analyze only captures from networks you own
> or have written permission to test. The operator alone is responsible.

## Quick start (step by step)

**Step 1 — Download the tool**

```bash
git clone https://github.com/CyberBoy50/PcapSeeker.git
cd PcapSeeker
```

Expected result: a `PcapSeeker` folder containing `pcapseeker.py`,
`make_sample_pcap.py`, `tests/` and this README.

**Step 2 — Check it runs**

```bash
python3 pcapseeker.py --version
```

Expected output:

```
PcapSeeker 1.0.0
```

**Step 3 — Run the included example (no real capture needed)**

First generate the synthetic sample capture:

```bash
python3 make_sample_pcap.py
```

Expected output:

```
wrote sample.pcap: 33 packets (synthetic sample traffic)
```

Then analyze it:

```bash
python3 pcapseeker.py sample.pcap
```

Expected output (real captured output — the sample deliberately contains
a port scan, a plaintext login form and a beaconing pattern):

```
PcapSeeker 1.0.0 — sample.pcap
AUTHORIZED USE ONLY — analyze only captures from networks you own or have written permission to test.

Packets: 33  Bytes: 2084  Duration: 75.0s  Malformed: 0  Flows: 24

Protocol breakdown:
  tcp          23 packets       1558 bytes
  udp          10 packets        526 bytes

Top talkers:
  192.168.1.50                                  2084 bytes
  192.168.1.10                                  1080 bytes
  93.184.216.34                                  846 bytes
  8.8.8.8                                        158 bytes

Top flows (by bytes):
  udp   192.168.1.50:4444 -> 93.184.216.34:9999  pkts 8/0  bytes 368/0  70.0s
  tcp   192.168.1.50:40000 -> 93.184.216.34:80  pkts 2/0  bytes 352/0  0.2s
  udp   192.168.1.50:5353 -> 8.8.8.8:53  pkts 1/1  bytes 71/87  0.05s
  tcp   192.168.1.50:40001 -> 93.184.216.34:443  pkts 1/0  bytes 126/0  0.0s

DNS domains:
  example.com                                        2 queries

HTTP hosts:
  example.com                                        2 requests

TLS SNI hosts:
  example.com                                        1 ClientHello(s)

Findings (4):
  [PS-001] (high) Port-scan pattern
      Evidence: 192.168.1.50 -> 192.168.1.10: 20 SYN packets to 20 distinct ports (e.g. [20, 21, 22, 23, 24, 25, 26, 27, 28, 29])
      One source probed many ports with bare SYNs — classic reconnaissance. Confirm whether this host was authorized to scan.
  [PS-003] (high) Plaintext credential indicator (form field)
      Evidence: 192.168.1.50 -> 93.184.216.34:80 POST /login carried field(s) ['password'] (values [REDACTED])
      A password-shaped field was sent over cleartext HTTP. Rotate the credential and enforce HTTPS.
  [PS-004] (low) Cleartext protocol in use (HTTP)
      Evidence: 2 packet(s) to port 80, e.g. 192.168.1.50 -> 93.184.216.34:80
      HTTP traffic is readable by anyone on the path. Prefer the encrypted equivalent where one exists.
  [PS-005] (medium) Possible beaconing (regular intervals)
      Evidence: 192.168.1.50 -> 93.184.216.34 (udp): 8 packets, mean interval 10.0s, variation 0.00
      Machine-regular timing can indicate C2 beaconing — or a legitimate poller. Identify the process.

Heuristic findings need analyst confirmation — a finding is a lead, not a verdict.
```

The command exits with code `1` because findings were reported (see
Exit codes below). Note the password value never appears — credential
values are always shown as `[REDACTED]`.

**Step 4 — Run it on your own capture**

```bash
python3 pcapseeker.py your-capture.pcapng
python3 pcapseeker.py your-capture.pcap --json
python3 pcapseeker.py your-capture.pcap --host 192.168.1.50 --proto dns
```

Expected result: the same report sections for your traffic; `--json`
prints the full machine-readable report instead.

## What it does

- **Formats:** classic pcap (all four magic numbers, micro/nanosecond,
  both byte orders) and pcapng (Section/Interface/Enhanced/Simple/
  Packet blocks, per-interface timestamp resolution).
- **Decoding:** Ethernet (+VLAN), Linux cooked (SLL) and raw-IP
  linktypes; IPv4/IPv6 (incl. extension-header walk); TCP, UDP, ICMP,
  ICMPv6, ARP. Truncated or undecodable packets are kept and counted as
  malformed — never silently dropped.
- **Application layer:** DNS queries/responses (compression pointers,
  A/AAAA/CNAME/NS/PTR answers), HTTP request line + Host + User-Agent,
  TLS ClientHello SNI extraction, DHCP message basics.
- **Inventories:** protocol breakdown, top talkers, 5-tuple flow table
  (packets/bytes per direction, duration), DNS domain inventory, HTTP
  host inventory, TLS SNI inventory, DHCP events.
- **Filters:** `--host`, `--port`, `--proto`
  (`tcp udp icmp icmpv6 arp dns http tls dhcp`), `--top N`.
- **Output:** human text report or `--json`.

## Findings (8 rules)

| Rule | Finding | What triggers it |
|---|---|---|
| PS-001 | Port-scan pattern | ≥15 bare SYNs to distinct ports, one source→target |
| PS-002 | Possible DNS tunneling | label ≥30 chars, name ≥60 chars, high-entropy names, or ≥5 TXT queries under one domain |
| PS-003 | Plaintext credential indicator | HTTP Basic/Bearer auth, password-shaped form fields, FTP PASS — values always `[REDACTED]` |
| PS-004 | Cleartext protocol in use | payload traffic to FTP/Telnet/HTTP/POP3/IMAP/SMTP ports |
| PS-005 | Possible beaconing | ≥6 packets at machine-regular intervals (variation < 0.25) |
| PS-006 | Large outbound transfer | ≥1 MB from a private host to one external host |
| PS-007 | ARP conflict | one IP claimed by ≥2 MAC addresses |
| PS-008 | Oversized ICMP payloads | ≥5 ICMP packets with ≥512-byte payloads |

Thresholds are tunable: `--scan-threshold`, `--large-bytes`.

## Exit codes

- `0` — analysis ran, no findings
- `1` — analysis ran, findings reported
- `2` — usage error or unreadable/invalid capture

## Tests

```bash
python3 -m unittest discover -s tests -v
```

50 tests cover pcap/pcapng parsing (both byte orders, nanosecond
magic), Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ARP/DHCP decoding, DNS and HTTP
parsing, TLS SNI extraction, every finding rule, credential redaction,
filters, JSON output and exit codes.

## Limits (honest list)

- No live capture — files only.
- No IP fragment reassembly: non-first fragments are counted but their
  payloads are not decoded.
- TLS payloads are not decrypted; only the cleartext ClientHello SNI
  is read. Encrypted ClientHello (ECH) hides SNI entirely.
- HTTP parsing works per packet; a request split across TCP segments
  may be missed (no stream reassembly).
- Findings are heuristics. Beaconing, tunneling and large-transfer
  rules can fire on legitimate traffic — a finding is a lead for an
  analyst, not a verdict.
- Linktypes other than Ethernet/SLL/raw-IP are reported as malformed
  rather than decoded.

## Credit

Inspired by [Subhanmalik138/java-pcap-analyzer](https://github.com/Subhanmalik138/java-pcap-analyzer)
(MIT), a zero-dependency Java pcap analyzer. PcapSeeker is an
independent Python re-implementation — no code was copied. New in this
edition: pcapng support, DNS/HTTP/TLS-SNI/DHCP decoding, security
findings with evidence, credential redaction, JSON reports, and a
synthetic sample-capture generator. The Java original's license is
respected; this project is MIT-licensed as well.

## License

MIT — see [LICENSE](LICENSE).
