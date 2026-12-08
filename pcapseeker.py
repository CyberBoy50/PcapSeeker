#!/usr/bin/env python3
"""PcapSeeker — zero-dependency pcap/pcapng security analyzer.

Parses classic pcap and pcapng captures with a hand-written struct-based
parser (no scapy, no tshark, no pip installs — Python 3.10+ standard
library only), builds flow tables and protocol inventories, and reports
defensive findings with evidence.

AUTHORIZED USE ONLY — analyze only captures from networks you own or
have written permission to test. The operator alone is responsible.

Inspired by Subhanmalik138/java-pcap-analyzer (MIT); this is an
independent Python re-implementation with pcapng support and
DNS/HTTP/TLS-SNI security analysis added. No code was copied.
"""

import argparse
import ipaddress
import json
import math
import re
import struct
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field

__version__ = "1.0.0"

DISCLAIMER = (
    "AUTHORIZED USE ONLY — analyze only captures from networks you own "
    "or have written permission to test."
)

# ---------------------------------------------------------------------------
# Packet model
# ---------------------------------------------------------------------------


@dataclass
class Packet:
    ts: float
    length: int  # captured length in bytes
    src_mac: str = ""
    dst_mac: str = ""
    ethertype: int = 0
    ip_version: int = 0
    src: str = ""
    dst: str = ""
    proto: str = ""  # tcp / udp / icmp / icmpv6 / arp / other
    proto_num: int = -1
    sport: int = -1
    dport: int = -1
    tcp_flags: int = 0
    payload: bytes = b""
    malformed: bool = False
    malformed_reason: str = ""
    dns: dict | None = None
    http: dict | None = None
    tls_sni: str = ""
    dhcp: dict | None = None
    arp: dict | None = None


# ---------------------------------------------------------------------------
# Capture file parsing (classic pcap + pcapng)
# ---------------------------------------------------------------------------

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),   # little-endian, microsecond
    b"\xa1\xb2\xc3\xd4": (">", 1e6),   # big-endian, microsecond
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),   # little-endian, nanosecond
    b"\xa1\xb2\x3c\x4d": (">", 1e9),   # big-endian, nanosecond
}


class CaptureError(Exception):
    pass


def _parse_classic_pcap(data: bytes):
    magic = data[:4]
    endian, frac_scale = _PCAP_MAGICS[magic]
    if len(data) < 24:
        raise CaptureError("truncated pcap global header")
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    packets = []
    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack_from(
            endian + "IIII", data, off
        )
        off += 16
        if incl_len > len(data) - off:
            packets.append((ts_sec + ts_frac / frac_scale, data[off:], linktype, True))
            break
        packets.append(
            (ts_sec + ts_frac / frac_scale, data[off:off + incl_len], linktype, False)
        )
        off += incl_len
    return packets


def _parse_pcapng(data: bytes):
    packets = []
    off = 0
    endian = "<"
    interfaces = []  # list of (linktype, ts_resolution_exp)
    n = len(data)
    while off + 12 <= n:
        block_type_raw = data[off:off + 4]
        if block_type_raw == b"\x0a\x0d\x0d\x0a":  # Section Header Block
            if off + 16 > n:
                break
            bom = data[off + 8:off + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureError("pcapng: bad byte-order magic")
            interfaces = []
            block_len = struct.unpack_from(endian + "I", data, off + 4)[0]
            if block_len < 12 or off + block_len > n:
                break
            off += block_len
            continue
        block_type, block_len = struct.unpack_from(endian + "II", data, off)
        if block_len < 12 or off + block_len > n:
            break
        body = data[off + 8:off + block_len - 4]
        if block_type == 0x00000001:  # Interface Description Block
            if len(body) >= 4:
                linktype = struct.unpack_from(endian + "H", body, 0)[0]
                tsresol = 6
                # walk options for if_tsresol (code 9)
                o = 8
                while o + 4 <= len(body):
                    code, olen = struct.unpack_from(endian + "HH", body, o)
                    if code == 0:
                        break
                    if code == 9 and olen >= 1 and o + 4 < len(body):
                        v = body[o + 4]
                        tsresol = v & 0x7F
                        if v & 0x80:  # power-of-2 resolution; approximate
                            tsresol = 6
                    o += 4 + ((olen + 3) & ~3)
                interfaces.append((linktype, tsresol))
        elif block_type == 0x00000006:  # Enhanced Packet Block
            if len(body) >= 20:
                iface_id, ts_high, ts_low, cap_len, _pkt_len = struct.unpack_from(
                    endian + "IIIII", body, 0
                )
                linktype, tsresol = (interfaces[iface_id]
                                     if iface_id < len(interfaces) else (1, 6))
                ts = ((ts_high << 32) | ts_low) / (10 ** tsresol)
                pkt = body[20:20 + cap_len]
                packets.append((ts, pkt, linktype, len(pkt) < cap_len))
        elif block_type == 0x00000003:  # Simple Packet Block
            if len(body) >= 4:
                pkt_len = struct.unpack_from(endian + "I", body, 0)[0]
                linktype = interfaces[0][0] if interfaces else 1
                pkt = body[4:4 + pkt_len]
                packets.append((0.0, pkt, linktype, len(pkt) < pkt_len))
        elif block_type == 0x00000002:  # (obsolete) Packet Block
            if len(body) >= 20:
                iface_id, _drops, ts_high, ts_low, cap_len, _pkt_len = \
                    struct.unpack_from(endian + "HHIIII", body, 0)
                linktype, tsresol = (interfaces[iface_id]
                                     if iface_id < len(interfaces) else (1, 6))
                ts = ((ts_high << 32) | ts_low) / (10 ** tsresol)
                pkt = body[20:20 + cap_len]
                packets.append((ts, pkt, linktype, len(pkt) < cap_len))
        off += block_len
    return packets


def read_capture(path: str):
    """Return list of (timestamp, raw_frame_bytes, linktype, truncated)."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise CaptureError(f"cannot read capture: {exc}") from exc
    if len(data) < 4:
        raise CaptureError("file too small to be a capture")
    if data[:4] in _PCAP_MAGICS:
        return _parse_classic_pcap(data)
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _parse_pcapng(data)
    raise CaptureError("unrecognized capture format (not pcap or pcapng)")


# ---------------------------------------------------------------------------
# Frame / packet decoding
# ---------------------------------------------------------------------------


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def decode_frame(ts: float, raw: bytes, linktype: int, truncated: bool) -> Packet:
    pkt = Packet(ts=ts, length=len(raw))
    if truncated:
        pkt.malformed = True
        pkt.malformed_reason = "packet truncated in capture file"
    try:
        if linktype == 1:  # Ethernet
            _decode_ethernet(pkt, raw)
        elif linktype == 113:  # Linux cooked (SLL)
            if len(raw) < 16:
                raise ValueError("short SLL frame")
            pkt.ethertype = struct.unpack_from(">H", raw, 14)[0]
            _decode_ip(pkt, raw[16:], pkt.ethertype)
        elif linktype in (101, 12, 14):  # raw IP
            if not raw:
                raise ValueError("empty frame")
            pkt.ethertype = 0x0800 if (raw[0] >> 4) == 4 else 0x86DD
            _decode_ip(pkt, raw, pkt.ethertype)
        else:
            pkt.malformed = True
            pkt.malformed_reason = f"unsupported linktype {linktype}"
    except Exception as exc:  # never silently drop: keep + flag
        pkt.malformed = True
        if not pkt.malformed_reason:
            pkt.malformed_reason = f"decode error: {exc}"
    return pkt


def _decode_ethernet(pkt: Packet, raw: bytes) -> None:
    if len(raw) < 14:
        raise ValueError("short ethernet frame")
    pkt.dst_mac = _mac(raw[0:6])
    pkt.src_mac = _mac(raw[6:12])
    ethertype = struct.unpack_from(">H", raw, 12)[0]
    off = 14
    while ethertype in (0x8100, 0x88A8):  # VLAN tags
        if len(raw) < off + 4:
            raise ValueError("short VLAN tag")
        ethertype = struct.unpack_from(">H", raw, off + 2)[0]
        off += 4
    pkt.ethertype = ethertype
    if ethertype == 0x0806:
        _decode_arp(pkt, raw[off:])
    else:
        _decode_ip(pkt, raw[off:], ethertype)


def _decode_arp(pkt: Packet, raw: bytes) -> None:
    pkt.proto = "arp"
    if len(raw) < 28:
        raise ValueError("short ARP packet")
    _htype, _ptype, _hlen, _plen, oper = struct.unpack_from(">HHBBH", raw, 0)
    sha = _mac(raw[8:14])
    spa = str(ipaddress.IPv4Address(raw[14:18]))
    tha = _mac(raw[18:24])
    tpa = str(ipaddress.IPv4Address(raw[24:28]))
    pkt.src, pkt.dst = spa, tpa
    pkt.arp = {"op": oper, "sender_mac": sha, "sender_ip": spa,
               "target_mac": tha, "target_ip": tpa}


def _decode_ip(pkt: Packet, raw: bytes, ethertype: int) -> None:
    if ethertype == 0x0800:
        _decode_ipv4(pkt, raw)
    elif ethertype == 0x86DD:
        _decode_ipv6(pkt, raw)
    else:
        pkt.proto = "other"


def _decode_ipv4(pkt: Packet, raw: bytes) -> None:
    if len(raw) < 20:
        raise ValueError("short IPv4 header")
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl:
        raise ValueError("bad IPv4 header length")
    total_len = struct.unpack_from(">H", raw, 2)[0]
    frag_off = struct.unpack_from(">H", raw, 6)[0] & 0x1FFF
    pkt.ip_version = 4
    pkt.proto_num = raw[9]
    pkt.src = str(ipaddress.IPv4Address(raw[12:16]))
    pkt.dst = str(ipaddress.IPv4Address(raw[16:20]))
    end = min(len(raw), total_len) if total_len >= ihl else len(raw)
    payload = raw[ihl:end]
    if frag_off:
        pkt.proto = "other"  # non-first fragment: no reassembly (stated limit)
        pkt.payload = payload
        return
    _decode_transport(pkt, payload)


def _decode_ipv6(pkt: Packet, raw: bytes) -> None:
    if len(raw) < 40:
        raise ValueError("short IPv6 header")
    payload_len = struct.unpack_from(">H", raw, 4)[0]
    next_hdr = raw[6]
    pkt.ip_version = 6
    pkt.src = str(ipaddress.IPv6Address(raw[8:24]))
    pkt.dst = str(ipaddress.IPv6Address(raw[24:40]))
    off = 40
    end = min(len(raw), 40 + payload_len) if payload_len else len(raw)
    # walk extension headers
    while next_hdr in (0, 43, 44, 50, 51, 60, 135):
        if next_hdr == 44:  # fragment
            if off + 8 > end:
                raise ValueError("short IPv6 fragment header")
            frag = struct.unpack_from(">H", raw, off + 2)[0]
            next_hdr = raw[off]
            off += 8
            if frag >> 3:  # non-first fragment
                pkt.proto_num = next_hdr
                pkt.proto = "other"
                pkt.payload = raw[off:end]
                return
            continue
        if off + 2 > end:
            raise ValueError("short IPv6 extension header")
        hdr_len = (raw[off + 1] + 1) * 8 if next_hdr != 51 else (raw[off + 1] + 2) * 4
        next_hdr = raw[off]
        off += hdr_len
        if off > end:
            raise ValueError("IPv6 extension header overruns packet")
    pkt.proto_num = next_hdr
    _decode_transport(pkt, raw[off:end])


def _decode_transport(pkt: Packet, raw: bytes) -> None:
    num = pkt.proto_num
    if num == 6:
        pkt.proto = "tcp"
        if len(raw) < 20:
            raise ValueError("short TCP header")
        pkt.sport, pkt.dport = struct.unpack_from(">HH", raw, 0)
        data_off = (raw[12] >> 4) * 4
        if data_off < 20 or len(raw) < data_off:
            raise ValueError("bad TCP header length")
        pkt.tcp_flags = raw[13]
        pkt.payload = raw[data_off:]
    elif num == 17:
        pkt.proto = "udp"
        if len(raw) < 8:
            raise ValueError("short UDP header")
        pkt.sport, pkt.dport, udp_len = struct.unpack_from(">HHH", raw, 0)
        end = min(len(raw), udp_len) if udp_len >= 8 else len(raw)
        pkt.payload = raw[8:end]
    elif num == 1:
        pkt.proto = "icmp"
        pkt.payload = raw[4:] if len(raw) >= 4 else b""
    elif num == 58:
        pkt.proto = "icmpv6"
        pkt.payload = raw[4:] if len(raw) >= 4 else b""
    else:
        pkt.proto = "other"
        pkt.payload = raw
    _decode_application(pkt)


# ---------------------------------------------------------------------------
# Application-layer decoding (DNS / HTTP / TLS SNI / DHCP)
# ---------------------------------------------------------------------------


def _decode_application(pkt: Packet) -> None:
    if not pkt.payload:
        return
    ports = {pkt.sport, pkt.dport}
    if 53 in ports:
        data = pkt.payload
        if pkt.proto == "tcp" and len(data) >= 2:
            data = data[2:]  # DNS-over-TCP length prefix
        dns = parse_dns(data)
        if dns:
            pkt.dns = dns
    if pkt.proto == "tcp":
        http = parse_http(pkt.payload)
        if http:
            pkt.http = http
        sni = parse_tls_sni(pkt.payload)
        if sni:
            pkt.tls_sni = sni
    if pkt.proto == "udp" and ports & {67, 68}:
        dhcp = parse_dhcp(pkt.payload)
        if dhcp:
            pkt.dhcp = dhcp


def _dns_name(data: bytes, off: int, depth: int = 0):
    labels = []
    jumped = False
    end = off
    while True:
        if off >= len(data):
            return None, end
        ln = data[off]
        if ln == 0:
            if not jumped:
                end = off + 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data) or depth > 8:
                return None, end
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            sub, _ = _dns_name(data, ptr, depth + 1)
            if sub is None:
                return None, end
            labels.append(sub)
            if not jumped:
                end = off + 2
            break
        if ln & 0xC0:
            return None, end
        off += 1
        if off + ln > len(data):
            return None, end
        labels.append(data[off:off + ln].decode("ascii", "replace"))
        off += ln
        if not jumped:
            end = off
    return ".".join(x for x in labels if x), end


_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
           16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}


def parse_dns(data: bytes):
    if len(data) < 12:
        return None
    _tid, flags, qd, an, _ns, _ar = struct.unpack_from(">HHHHHH", data, 0)
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    off = 12
    questions = []
    for _ in range(qd):
        name, off = _dns_name(data, off)
        if name is None or off + 4 > len(data):
            return None
        qtype = struct.unpack_from(">H", data, off)[0]
        off += 4
        questions.append({"name": name, "qtype": _QTYPES.get(qtype, str(qtype))})
    answers = []
    for _ in range(an):
        name, off = _dns_name(data, off)
        if name is None or off + 10 > len(data):
            break
        atype, _cls, _ttl, rdlen = struct.unpack_from(">HHIH", data, off)
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        value = ""
        if atype == 1 and len(rdata) == 4:
            value = str(ipaddress.IPv4Address(rdata))
        elif atype == 28 and len(rdata) == 16:
            value = str(ipaddress.IPv6Address(rdata))
        elif atype in (2, 5, 12):
            value, _ = _dns_name(data, off - rdlen)
            value = value or ""
        answers.append({"name": name, "type": _QTYPES.get(atype, str(atype)),
                        "value": value})
    return {"response": is_response, "rcode": rcode,
            "questions": questions, "answers": answers}


_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
                 b"OPTIONS ", b"PATCH ", b"TRACE ", b"CONNECT ")
_CRED_RE = re.compile(r"(?i)\b(password|passwd|pwd|pass)\s*=\s*([^&\s\"']+)")
_AUTH_RE = re.compile(r"(?i)^authorization:\s*(basic|bearer)\s+(\S+)")


def redact(text: str) -> str:
    """Replace credential values with [REDACTED]; never leak secrets."""
    text = _CRED_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    text = re.sub(r"(?i)(authorization:\s*(?:basic|bearer)\s+)\S+",
                  r"\1[REDACTED]", text)
    return text


def parse_http(data: bytes):
    if not (data.startswith(_HTTP_METHODS) or data.startswith(b"HTTP/")):
        return None
    try:
        text = data.decode("latin-1")
    except Exception:
        return None
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    if not lines:
        return None
    first = lines[0].strip()
    info = {"first_line": redact(first), "host": "", "user_agent": "",
            "method": "", "uri": "", "status": "", "auth_scheme": "",
            "credential_fields": []}
    if first.startswith("HTTP/"):
        parts = first.split(" ", 2)
        info["status"] = parts[1] if len(parts) > 1 else ""
    else:
        parts = first.split(" ")
        info["method"] = parts[0] if parts else ""
        info["uri"] = redact(parts[1]) if len(parts) > 1 else ""
    for line in lines[1:]:
        low = line.lower()
        if low.startswith("host:"):
            info["host"] = line.split(":", 1)[1].strip()
        elif low.startswith("user-agent:"):
            info["user_agent"] = line.split(":", 1)[1].strip()
        else:
            m = _AUTH_RE.match(line.strip())
            if m:
                info["auth_scheme"] = m.group(1).lower()
    haystack = first + " " + body
    for m in _CRED_RE.finditer(haystack):
        info["credential_fields"].append(m.group(1).lower())
    return info


def parse_tls_sni(data: bytes) -> str:
    """Extract SNI from a TLS ClientHello (first record only)."""
    try:
        if len(data) < 5 or data[0] != 0x16:  # handshake record
            return ""
        rec_len = struct.unpack_from(">H", data, 3)[0]
        rec = data[5:5 + rec_len]
        if len(rec) < 4 or rec[0] != 0x01:  # ClientHello
            return ""
        hs_len = int.from_bytes(rec[1:4], "big")
        body = rec[4:4 + hs_len]
        off = 2 + 32  # client version + random
        if off >= len(body):
            return ""
        sid_len = body[off]
        off += 1 + sid_len
        if off + 2 > len(body):
            return ""
        cs_len = struct.unpack_from(">H", body, off)[0]
        off += 2 + cs_len
        if off >= len(body):
            return ""
        comp_len = body[off]
        off += 1 + comp_len
        if off + 2 > len(body):
            return ""
        ext_total = struct.unpack_from(">H", body, off)[0]
        off += 2
        ext_end = min(len(body), off + ext_total)
        while off + 4 <= ext_end:
            etype, elen = struct.unpack_from(">HH", body, off)
            off += 4
            if etype == 0x0000 and elen >= 5:  # server_name
                p = off
                _list_len = struct.unpack_from(">H", body, p)[0]
                p += 2
                if body[p] != 0:  # host_name type
                    return ""
                p += 1
                name_len = struct.unpack_from(">H", body, p)[0]
                p += 2
                return body[p:p + name_len].decode("ascii", "replace")
            off += elen
    except Exception:
        return ""
    return ""


_DHCP_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
               5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}


def parse_dhcp(data: bytes):
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
        return None
    op = data[0]
    xid = struct.unpack_from(">I", data, 4)[0]
    ciaddr = str(ipaddress.IPv4Address(data[12:16]))
    yiaddr = str(ipaddress.IPv4Address(data[16:20]))
    chaddr = _mac(data[28:34])
    info = {"op": "request" if op == 1 else "reply", "xid": xid,
            "client_ip": ciaddr, "your_ip": yiaddr, "client_mac": chaddr,
            "message_type": "", "hostname": "", "requested_ip": "",
            "server_id": ""}
    off = 240
    while off < len(data):
        code = data[off]
        if code == 255:
            break
        if code == 0:
            off += 1
            continue
        if off + 1 >= len(data):
            break
        olen = data[off + 1]
        val = data[off + 2:off + 2 + olen]
        if code == 53 and olen >= 1:
            info["message_type"] = _DHCP_TYPES.get(val[0], str(val[0]))
        elif code == 12:
            info["hostname"] = val.decode("ascii", "replace")
        elif code == 50 and olen == 4:
            info["requested_ip"] = str(ipaddress.IPv4Address(val))
        elif code == 54 and olen == 4:
            info["server_id"] = str(ipaddress.IPv4Address(val))
        off += 2 + olen
    return info


# ---------------------------------------------------------------------------
# Analysis: flows, inventories, findings
# ---------------------------------------------------------------------------


def _is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except ValueError:
        return False


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass
class Flow:
    proto: str
    a: str
    aport: int
    b: str
    bport: int
    packets_ab: int = 0
    packets_ba: int = 0
    bytes_ab: int = 0
    bytes_ba: int = 0
    first_ts: float = 0.0
    last_ts: float = 0.0
    times_ab: list = field(default_factory=list)
    times_ba: list = field(default_factory=list)

    @property
    def packets(self):
        return self.packets_ab + self.packets_ba

    @property
    def bytes(self):
        return self.bytes_ab + self.bytes_ba

    @property
    def duration(self):
        return max(0.0, self.last_ts - self.first_ts)


def build_flows(packets):
    flows = {}
    for p in packets:
        if p.proto not in ("tcp", "udp", "icmp", "icmpv6") or not p.src:
            continue
        ep1 = (p.src, p.sport)
        ep2 = (p.dst, p.dport)
        key_fwd = (p.proto, ep1, ep2)
        key_rev = (p.proto, ep2, ep1)
        if key_fwd in flows:
            fl, forward = flows[key_fwd], True
        elif key_rev in flows:
            fl, forward = flows[key_rev], False
        else:
            fl = Flow(p.proto, p.src, p.sport, p.dst, p.dport,
                      first_ts=p.ts, last_ts=p.ts)
            flows[key_fwd] = fl
            forward = True
        if forward:
            fl.packets_ab += 1
            fl.bytes_ab += p.length
            fl.times_ab.append(p.ts)
        else:
            fl.packets_ba += 1
            fl.bytes_ba += p.length
            fl.times_ba.append(p.ts)
        fl.first_ts = min(fl.first_ts, p.ts) if fl.packets > 1 else p.ts
        fl.last_ts = max(fl.last_ts, p.ts)
    return sorted(flows.values(), key=lambda f: -f.bytes)


CLEARTEXT_PORTS = {21: ("FTP", "medium"), 23: ("Telnet", "high"),
                   80: ("HTTP", "low"), 110: ("POP3", "medium"),
                   143: ("IMAP", "medium"), 25: ("SMTP", "low")}


def run_findings(packets, flows, scan_threshold=15, large_bytes=1_000_000):
    findings = []

    def add(rule, severity, title, evidence, detail):
        findings.append({"rule": rule, "severity": severity, "title": title,
                         "evidence": evidence, "detail": detail})

    # PS-001: port scan — many SYN-only packets to distinct ports
    syn_targets = defaultdict(set)
    syn_counts = Counter()
    for p in packets:
        if p.proto == "tcp" and (p.tcp_flags & 0x02) and not (p.tcp_flags & 0x10):
            syn_targets[(p.src, p.dst)].add(p.dport)
            syn_counts[(p.src, p.dst)] += 1
    for (src, dst), ports in sorted(syn_targets.items()):
        if len(ports) >= scan_threshold:
            sample = sorted(ports)[:10]
            add("PS-001", "high", "Port-scan pattern",
                f"{src} -> {dst}: {syn_counts[(src, dst)]} SYN packets to "
                f"{len(ports)} distinct ports (e.g. {sample})",
                "One source probed many ports with bare SYNs — classic "
                "reconnaissance. Confirm whether this host was authorized "
                "to scan.")

    # PS-002: DNS tunneling heuristics
    dns_names = []
    txt_by_domain = Counter()
    for p in packets:
        if p.dns and not p.dns["response"]:
            for q in p.dns["questions"]:
                dns_names.append((p.src, q["name"], q["qtype"]))
                if q["qtype"] == "TXT":
                    parts = q["name"].split(".")
                    txt_by_domain[".".join(parts[-2:])] += 1
    for src, name, _qt in dns_names:
        labels = name.split(".")
        longest = max((len(x) for x in labels), default=0)
        ent = _entropy(name.replace(".", ""))
        if longest >= 30 or len(name) >= 60 or (len(name) >= 40 and ent >= 4.0):
            add("PS-002", "medium", "Possible DNS tunneling (long/encoded label)",
                f"{src} queried {name[:80]} (len={len(name)}, "
                f"longest label={longest}, entropy={ent:.2f})",
                "Very long or high-entropy DNS labels can carry encoded "
                "data out of a network. Inspect the querying host.")
            break  # one evidence line per rule section is enough here
    for domain, count in txt_by_domain.most_common():
        if count >= 5:
            add("PS-002", "medium", "Possible DNS tunneling (TXT-heavy)",
                f"{count} TXT queries under {domain}",
                "TXT records are a common DNS-tunnel carrier. Confirm the "
                "service behind this domain.")
            break

    # PS-003: plaintext credentials (values always redacted)
    for p in packets:
        if p.http:
            if p.http["auth_scheme"]:
                add("PS-003", "high", "Plaintext credential indicator (HTTP auth)",
                    f"{p.src} -> {p.dst}:{p.dport} sent HTTP "
                    f"{p.http['auth_scheme']} Authorization to "
                    f"{p.http['host'] or p.dst} (value [REDACTED])",
                    "Credentials crossed the wire in cleartext HTTP. "
                    "Rotate them and move the service to HTTPS.")
                break
    for p in packets:
        if p.http and p.http["credential_fields"]:
            add("PS-003", "high", "Plaintext credential indicator (form field)",
                f"{p.src} -> {p.dst}:{p.dport} {p.http['method']} "
                f"{p.http['uri'][:80]} carried field(s) "
                f"{sorted(set(p.http['credential_fields']))} (values [REDACTED])",
                "A password-shaped field was sent over cleartext HTTP. "
                "Rotate the credential and enforce HTTPS.")
            break
    for p in packets:
        if p.proto == "tcp" and p.dport == 21 and p.payload:
            m = re.search(rb"(?i)\bPASS\s+\S+", p.payload)
            if m:
                add("PS-003", "high", "Plaintext credential indicator (FTP PASS)",
                    f"{p.src} -> {p.dst}:21 sent FTP PASS (value [REDACTED])",
                    "FTP sends passwords in cleartext. Move to SFTP/FTPS "
                    "and rotate the password.")
                break

    # PS-004: cleartext protocols in use
    seen_clear = {}
    for p in packets:
        # require payload so bare scan SYNs to these ports don't count as use
        if p.proto == "tcp" and p.payload and p.dport in CLEARTEXT_PORTS:
            name, sev = CLEARTEXT_PORTS[p.dport]
            seen_clear.setdefault(p.dport, (name, sev, 0, p.src, p.dst))
            n, s, d = seen_clear[p.dport][2], seen_clear[p.dport][3], seen_clear[p.dport][4]
            seen_clear[p.dport] = (name, sev, n + 1, s, d)
    for port, (name, sev, count, s, d) in sorted(seen_clear.items()):
        add("PS-004", sev, f"Cleartext protocol in use ({name})",
            f"{count} packet(s) to port {port}, e.g. {s} -> {d}:{port}",
            f"{name} traffic is readable by anyone on the path. "
            "Prefer the encrypted equivalent where one exists.")

    # PS-005: beaconing — regular-interval small flows
    for fl in flows:
        for times, direction in ((fl.times_ab, f"{fl.a} -> {fl.b}"),
                                 (fl.times_ba, f"{fl.b} -> {fl.a}")):
            if len(times) < 6:
                continue
            gaps = [b - a for a, b in zip(times, times[1:]) if b > a]
            if len(gaps) < 5:
                continue
            mean = sum(gaps) / len(gaps)
            if mean < 1 or mean > 3600:
                continue
            var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
            cv = math.sqrt(var) / mean if mean else 1.0
            if cv < 0.25:
                add("PS-005", "medium", "Possible beaconing (regular intervals)",
                    f"{direction} ({fl.proto}): {len(times)} packets, mean "
                    f"interval {mean:.1f}s, variation {cv:.2f}",
                    "Machine-regular timing can indicate C2 beaconing — "
                    "or a legitimate poller. Identify the process.")
                break

    # PS-006: large outbound transfer to one external host
    outbound = Counter()
    for p in packets:
        if p.src and p.dst and _is_private(p.src) and not _is_private(p.dst):
            outbound[(p.src, p.dst)] += p.length
    for (src, dst), total in outbound.most_common():
        if total >= large_bytes:
            add("PS-006", "medium", "Large outbound transfer",
                f"{src} -> {dst}: {total} bytes ({total / 1e6:.2f} MB)",
                "A large upload to a single external host can be backup/"
                "sync — or exfiltration. Confirm the destination.")
            break

    # PS-007: ARP conflict — one IP claimed by multiple MACs
    arp_map = defaultdict(set)
    for p in packets:
        if p.arp:
            arp_map[p.arp["sender_ip"]].add(p.arp["sender_mac"])
    for ip, macs in sorted(arp_map.items()):
        if len(macs) >= 2:
            add("PS-007", "high", "ARP conflict (possible spoofing)",
                f"{ip} claimed by {len(macs)} MACs: {sorted(macs)}",
                "One IP answering from several MACs suggests ARP "
                "spoofing or a misconfigured failover pair.")

    # PS-008: oversized ICMP payloads (possible ICMP tunneling)
    icmp_big = Counter()
    for p in packets:
        if p.proto in ("icmp", "icmpv6") and len(p.payload) >= 512:
            icmp_big[(p.src, p.dst)] += 1
    for (src, dst), count in icmp_big.most_common():
        if count >= 5:
            add("PS-008", "medium", "Oversized ICMP payloads",
                f"{src} -> {dst}: {count} ICMP packets with >=512-byte payloads",
                "Bulk data inside ICMP can be a tunnel. Inspect the host.")
            break

    return findings


def analyze(packets, top=10, scan_threshold=15, large_bytes=1_000_000):
    flows = build_flows(packets)
    proto_counts = Counter(p.proto or "unknown" for p in packets)
    proto_bytes = Counter()
    talkers = Counter()
    for p in packets:
        proto_bytes[p.proto or "unknown"] += p.length
        if p.src:
            talkers[p.src] += p.length
        if p.dst:
            talkers[p.dst] += p.length
    dns_domains = Counter()
    dns_types = Counter()
    for p in packets:
        if p.dns:
            for q in p.dns["questions"]:
                dns_domains[q["name"]] += 1
                dns_types[q["qtype"]] += 1
    http_hosts = Counter()
    user_agents = Counter()
    for p in packets:
        if p.http:
            if p.http["host"]:
                http_hosts[p.http["host"]] += 1
            if p.http["user_agent"]:
                user_agents[p.http["user_agent"]] += 1
    sni_hosts = Counter(p.tls_sni for p in packets if p.tls_sni)
    dhcp_events = [p.dhcp for p in packets if p.dhcp]
    malformed = [p for p in packets if p.malformed]
    findings = run_findings(packets, flows, scan_threshold, large_bytes)
    duration = 0.0
    if packets:
        duration = max(p.ts for p in packets) - min(p.ts for p in packets)
    return {
        "packet_count": len(packets),
        "total_bytes": sum(p.length for p in packets),
        "duration_s": round(duration, 3),
        "malformed_count": len(malformed),
        "protocols": {k: {"packets": proto_counts[k], "bytes": proto_bytes[k]}
                      for k in sorted(proto_counts)},
        "top_talkers": [{"host": h, "bytes": b}
                        for h, b in talkers.most_common(top)],
        "flows": [{
            "proto": f.proto, "src": f.a, "sport": f.aport,
            "dst": f.b, "dport": f.bport,
            "packets_ab": f.packets_ab, "packets_ba": f.packets_ba,
            "bytes_ab": f.bytes_ab, "bytes_ba": f.bytes_ba,
            "duration_s": round(f.duration, 3),
        } for f in flows[:top]],
        "flow_count": len(flows),
        "dns_domains": [{"domain": d, "queries": c}
                        for d, c in dns_domains.most_common(top)],
        "dns_types": dict(sorted(dns_types.items())),
        "http_hosts": [{"host": h, "requests": c}
                       for h, c in http_hosts.most_common(top)],
        "user_agents": [{"user_agent": u, "requests": c}
                        for u, c in user_agents.most_common(top)],
        "tls_sni": [{"sni": s, "hellos": c}
                    for s, c in sni_hosts.most_common(top)],
        "dhcp_events": dhcp_events[:top],
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Filtering + reporting + CLI
# ---------------------------------------------------------------------------


def apply_filters(packets, host=None, port=None, proto=None):
    out = packets
    if host:
        out = [p for p in out if p.src == host or p.dst == host]
    if port is not None:
        out = [p for p in out if p.sport == port or p.dport == port]
    if proto:
        want = proto.lower()
        def match(p):
            if want == "dns":
                return p.dns is not None
            if want == "http":
                return p.http is not None
            if want == "tls":
                return bool(p.tls_sni)
            if want == "dhcp":
                return p.dhcp is not None
            return p.proto == want
        out = [p for p in out if match(p)]
    return out


def format_text(result: dict, source: str) -> str:
    lines = []
    lines.append(f"PcapSeeker {__version__} — {source}")
    lines.append(DISCLAIMER)
    lines.append("")
    lines.append(f"Packets: {result['packet_count']}  Bytes: {result['total_bytes']}  "
                 f"Duration: {result['duration_s']}s  "
                 f"Malformed: {result['malformed_count']}  Flows: {result['flow_count']}")
    lines.append("")
    lines.append("Protocol breakdown:")
    for name, s in result["protocols"].items():
        lines.append(f"  {name:<8} {s['packets']:>6} packets  {s['bytes']:>9} bytes")
    lines.append("")
    lines.append("Top talkers:")
    for t in result["top_talkers"]:
        lines.append(f"  {t['host']:<40} {t['bytes']:>9} bytes")
    lines.append("")
    lines.append("Top flows (by bytes):")
    for f in result["flows"]:
        lines.append(
            f"  {f['proto']:<5} {f['src']}:{f['sport']} -> {f['dst']}:{f['dport']}  "
            f"pkts {f['packets_ab']}/{f['packets_ba']}  "
            f"bytes {f['bytes_ab']}/{f['bytes_ba']}  {f['duration_s']}s")
    if result["dns_domains"]:
        lines.append("")
        lines.append("DNS domains:")
        for d in result["dns_domains"]:
            lines.append(f"  {d['domain']:<50} {d['queries']} queries")
    if result["http_hosts"]:
        lines.append("")
        lines.append("HTTP hosts:")
        for h in result["http_hosts"]:
            lines.append(f"  {h['host']:<50} {h['requests']} requests")
    if result["tls_sni"]:
        lines.append("")
        lines.append("TLS SNI hosts:")
        for s in result["tls_sni"]:
            lines.append(f"  {s['sni']:<50} {s['hellos']} ClientHello(s)")
    if result["dhcp_events"]:
        lines.append("")
        lines.append("DHCP events:")
        for e in result["dhcp_events"]:
            lines.append(f"  {e['message_type'] or e['op']:<10} client {e['client_mac']} "
                         f"host={e['hostname'] or '-'} ip={e['your_ip']}")
    lines.append("")
    if result["findings"]:
        lines.append(f"Findings ({len(result['findings'])}):")
        for f in result["findings"]:
            lines.append(f"  [{f['rule']}] ({f['severity']}) {f['title']}")
            lines.append(f"      Evidence: {f['evidence']}")
            lines.append(f"      {f['detail']}")
    else:
        lines.append("Findings: none")
    lines.append("")
    lines.append("Heuristic findings need analyst confirmation — a finding "
                 "is a lead, not a verdict.")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="pcapseeker",
        description="Zero-dependency pcap/pcapng security analyzer "
                    "(Python standard library only).",
        epilog=DISCLAIMER)
    parser.add_argument("capture", nargs="?", help="pcap or pcapng file to analyze")
    parser.add_argument("--version", action="version",
                        version=f"PcapSeeker {__version__}")
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    parser.add_argument("--top", type=int, default=10,
                        help="rows per table (default 10)")
    parser.add_argument("--host", help="only packets to/from this host")
    parser.add_argument("--port", type=int, help="only packets on this port")
    parser.add_argument("--proto",
                        help="only this protocol: tcp udp icmp icmpv6 arp "
                             "dns http tls dhcp")
    parser.add_argument("--scan-threshold", type=int, default=15,
                        help="distinct SYN ports that count as a scan (default 15)")
    parser.add_argument("--large-bytes", type=int, default=1_000_000,
                        help="outbound bytes that count as large (default 1000000)")
    args = parser.parse_args(argv)
    if not args.capture:
        parser.print_usage(sys.stderr)
        return 2
    try:
        raw_packets = read_capture(args.capture)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    packets = [decode_frame(ts, raw, lt, trunc)
               for ts, raw, lt, trunc in raw_packets]
    packets = apply_filters(packets, host=args.host, port=args.port,
                            proto=args.proto)
    result = analyze(packets, top=args.top,
                     scan_threshold=args.scan_threshold,
                     large_bytes=args.large_bytes)
    if args.json:
        payload = {"tool": "PcapSeeker", "version": __version__,
                   "source": args.capture, "disclaimer": DISCLAIMER}
        payload.update(result)
        print(json.dumps(payload, indent=2))
    else:
        print(format_text(result, args.capture))
    return 1 if result["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
