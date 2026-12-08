#!/usr/bin/env python3
"""Generate a synthetic sample capture for PcapSeeker's Quick start.

Writes sample.pcap (classic pcap) containing known, harmless synthetic
traffic — no real network data:
  * a normal DNS query/response for example.com
  * a normal HTTP GET and one HTTP POST /login with a fake password
    field (so the plaintext-credential finding fires; the tool redacts
    the value in its output)
  * one TLS ClientHello with SNI example.com
  * a port-scan pattern: 20 bare SYNs to 20 distinct ports
  * a beaconing pattern: 8 small UDP packets every 10 seconds

Usage: python3 make_sample_pcap.py [output.pcap]
"""

import struct
import sys

CLIENT = "192.168.1.50"
SERVER = "93.184.216.34"      # example.com (synthetic use)
LAN_HOST = "192.168.1.10"
DNS_SERVER = "8.8.8.8"
CLIENT_MAC = bytes.fromhex("aabbccddeeff")
SERVER_MAC = bytes.fromhex("112233445566")
BASE_TS = 1_700_000_000.0


def _ip_bytes(ip):
    return bytes(int(x) for x in ip.split("."))


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def eth(dst_mac, src_mac, ethertype, payload):
    return dst_mac + src_mac + struct.pack(">H", ethertype) + payload


def ipv4(src, dst, proto, payload, ident=1):
    header = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), ident,
                         0x4000, 64, proto, 0) + _ip_bytes(src) + _ip_bytes(dst)
    csum = _checksum(header)
    header = header[:10] + struct.pack(">H", csum) + header[12:]
    return header + payload


def tcp(sport, dport, flags, payload=b"", seq=1000, ack=0):
    header = struct.pack(">HHIIBBHHH", sport, dport, seq, ack,
                         5 << 4, flags, 65535, 0, 0)
    return header + payload


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_query(name, qtype=1, tid=0x1234):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"
    return struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + labels + \
        struct.pack(">HH", qtype, 1)


def dns_response(name, ip, tid=0x1234):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"
    header = struct.pack(">HHHHHH", tid, 0x8180, 1, 1, 0, 0)
    question = labels + struct.pack(">HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + _ip_bytes(ip)
    return header + question + answer


def tls_client_hello(sni):
    name = sni.encode()
    sni_ext = struct.pack(">HH", 0, 2 + 1 + 2 + len(name)) + \
        struct.pack(">H", 1 + 2 + len(name)) + b"\x00" + \
        struct.pack(">H", len(name)) + name
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + \
        struct.pack(">H", 2) + b"\x13\x01" + b"\x01\x00" + \
        struct.pack(">H", len(sni_ext)) + sni_ext
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def frame_tcp(src, dst, sport, dport, flags, payload=b"", seq=1000, ack=0):
    return eth(SERVER_MAC, CLIENT_MAC, 0x0800,
               ipv4(src, dst, 6, tcp(sport, dport, flags, payload, seq, ack)))


def frame_udp(src, dst, sport, dport, payload):
    return eth(SERVER_MAC, CLIENT_MAC, 0x0800,
               ipv4(src, dst, 17, udp(sport, dport, payload)))


def build_packets():
    pkts = []  # (offset_seconds, frame_bytes)

    # DNS query + response
    pkts.append((0.0, frame_udp(CLIENT, DNS_SERVER, 5353, 53,
                                dns_query("example.com"))))
    pkts.append((0.05, frame_udp(DNS_SERVER, CLIENT, 53, 5353,
                                 dns_response("example.com", SERVER))))

    # HTTP GET (normal) + POST /login with a FAKE password field
    get = (b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
           b"User-Agent: SampleBrowser/1.0\r\n\r\n")
    pkts.append((0.2, frame_tcp(CLIENT, SERVER, 40000, 80, 0x18, get)))
    post = (b"POST /login HTTP/1.1\r\nHost: example.com\r\n"
            b"User-Agent: SampleBrowser/1.0\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
            b"username=demo&password=FAKE-SAMPLE-PASSWORD")
    pkts.append((0.4, frame_tcp(CLIENT, SERVER, 40000, 80, 0x18, post)))

    # TLS ClientHello with SNI
    pkts.append((0.6, frame_tcp(CLIENT, SERVER, 40001, 443, 0x18,
                                tls_client_hello("example.com"))))

    # Port-scan pattern: 20 bare SYNs to 20 distinct ports on a LAN host
    for i in range(20):
        pkts.append((1.0 + i * 0.01,
                     frame_tcp(CLIENT, LAN_HOST, 50000 + i, 20 + i, 0x02)))

    # Beaconing pattern: 8 small UDP packets every 10 seconds
    for i in range(8):
        pkts.append((5.0 + i * 10.0,
                     frame_udp(CLIENT, SERVER, 4444, 9999, b"ping")))

    pkts.sort(key=lambda x: x[0])
    return pkts


def write_pcap(path):
    pkts = build_packets()
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for offset, frame in pkts:
            ts = BASE_TS + offset
            sec = int(ts)
            usec = int((ts - sec) * 1e6)
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)
    return len(pkts)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    count = write_pcap(path)
    print(f"wrote {path}: {count} packets (synthetic sample traffic)")


if __name__ == "__main__":
    main()
