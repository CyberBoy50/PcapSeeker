"""Unit tests for PcapSeeker. Run: python3 -m unittest discover -s tests -v"""

import io
import json
import os
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pcapseeker as ps
import make_sample_pcap as gen


def write_tmp(data, suffix=".pcap"):
    fd, path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def classic_pcap(frames, endian="<", nano=False):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1)
    for ts, frame in frames:
        sec = int(ts)
        frac = int((ts - sec) * (1e9 if nano else 1e6))
        out += struct.pack(endian + "IIII", sec, frac, len(frame), len(frame))
        out += frame
    return out


def pcapng(frames):
    def block(btype, body):
        total = 12 + len(body)
        return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

    def pad(b):
        return b + b"\x00" * ((4 - len(b) % 4) % 4)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(0x00000001, struct.pack("<HHI", 1, 0, 65535))
    out = shb + idb
    for ts, frame in frames:
        raw_ts = int(ts * 1e6)
        body = struct.pack("<IIIII", 0, raw_ts >> 32, raw_ts & 0xFFFFFFFF,
                           len(frame), len(frame)) + pad(frame)
        out += block(0x00000006, body)
    return out


def decode_all(path):
    return [ps.decode_frame(ts, raw, lt, trunc)
            for ts, raw, lt, trunc in ps.read_capture(path)]


class TestCaptureParsing(unittest.TestCase):
    def setUp(self):
        self.frames = gen.build_packets()

    def test_classic_pcap_le(self):
        path = write_tmp(classic_pcap(self.frames))
        pkts = ps.read_capture(path)
        self.assertEqual(len(pkts), len(self.frames))

    def test_classic_pcap_be(self):
        path = write_tmp(classic_pcap(self.frames, endian=">"))
        self.assertEqual(len(ps.read_capture(path)), len(self.frames))

    def test_classic_pcap_nano(self):
        path = write_tmp(classic_pcap(self.frames, nano=True))
        pkts = ps.read_capture(path)
        self.assertAlmostEqual(pkts[0][0], self.frames[0][0], places=3)

    def test_pcapng(self):
        path = write_tmp(pcapng(self.frames), suffix=".pcapng")
        pkts = ps.read_capture(path)
        self.assertEqual(len(pkts), len(self.frames))
        self.assertAlmostEqual(pkts[0][0], self.frames[0][0], places=3)

    def test_bad_format_rejected(self):
        path = write_tmp(b"not a capture at all")
        with self.assertRaises(ps.CaptureError):
            ps.read_capture(path)

    def test_missing_file_rejected(self):
        with self.assertRaises(ps.CaptureError):
            ps.read_capture("/nonexistent/nope.pcap")

    def test_truncated_packet_kept_and_flagged(self):
        data = classic_pcap(self.frames[:1])
        path = write_tmp(data[:-5])  # cut inside the packet body
        pkts = decode_all(path)
        self.assertEqual(len(pkts), 1)
        self.assertTrue(pkts[0].malformed)


class TestDecoding(unittest.TestCase):
    def setUp(self):
        self.pkts = [ps.decode_frame(gen.BASE_TS + off, fr, 1, False)
                     for off, fr in gen.build_packets()]

    def test_ethernet_ipv4_tcp(self):
        http_pkt = next(p for p in self.pkts if p.dport == 80)
        self.assertEqual(http_pkt.proto, "tcp")
        self.assertEqual(http_pkt.src, gen.CLIENT)
        self.assertEqual(http_pkt.dst, gen.SERVER)
        self.assertEqual(http_pkt.ip_version, 4)

    def test_syn_flags(self):
        syns = [p for p in self.pkts
                if p.proto == "tcp" and p.tcp_flags & 0x02]
        self.assertEqual(len(syns), 20)

    def test_dns_query_decode(self):
        q = next(p.dns for p in self.pkts if p.dns and not p.dns["response"])
        self.assertEqual(q["questions"][0]["name"], "example.com")
        self.assertEqual(q["questions"][0]["qtype"], "A")

    def test_dns_response_decode(self):
        r = next(p.dns for p in self.pkts if p.dns and p.dns["response"])
        self.assertEqual(r["answers"][0]["value"], gen.SERVER)

    def test_http_get_parse(self):
        h = next(p.http for p in self.pkts
                 if p.http and p.http["method"] == "GET")
        self.assertEqual(h["host"], "example.com")
        self.assertEqual(h["user_agent"], "SampleBrowser/1.0")
        self.assertEqual(h["uri"], "/index.html")

    def test_http_credential_field_detected(self):
        h = next(p.http for p in self.pkts
                 if p.http and p.http["method"] == "POST")
        self.assertIn("password", h["credential_fields"])

    def test_tls_sni_extraction(self):
        snis = [p.tls_sni for p in self.pkts if p.tls_sni]
        self.assertEqual(snis, ["example.com"])

    def test_tls_sni_rejects_garbage(self):
        self.assertEqual(ps.parse_tls_sni(b"\x16\x03\x01\x00\x05junk!"), "")
        self.assertEqual(ps.parse_tls_sni(b"GET / HTTP/1.1\r\n\r\n"), "")

    def test_http_rejects_non_http(self):
        self.assertIsNone(ps.parse_http(b"\x00\x01\x02binary"))

    def test_dns_rejects_short(self):
        self.assertIsNone(ps.parse_dns(b"\x12\x34"))

    def test_ipv6_decode(self):
        # IPv6 + UDP frame built by hand
        payload = gen.udp(1234, 53, gen.dns_query("v6.example.org"))
        v6 = struct.pack(">IHBB", 0x60000000, len(payload), 17, 64) + \
            bytes.fromhex("20010db8000000000000000000000001") + \
            bytes.fromhex("20010db8000000000000000000000002")
        frame = gen.eth(gen.SERVER_MAC, gen.CLIENT_MAC, 0x86DD, v6 + payload)
        pkt = ps.decode_frame(0.0, frame, 1, False)
        self.assertEqual(pkt.ip_version, 6)
        self.assertEqual(pkt.proto, "udp")
        self.assertEqual(pkt.dns["questions"][0]["name"], "v6.example.org")

    def test_vlan_tag_decode(self):
        inner = gen.ipv4(gen.CLIENT, gen.SERVER, 17,
                         gen.udp(1, 2, b"hi"))
        frame = gen.SERVER_MAC + gen.CLIENT_MAC + \
            struct.pack(">HHH", 0x8100, 7, 0x0800) + inner
        pkt = ps.decode_frame(0.0, frame, 1, False)
        self.assertEqual(pkt.proto, "udp")
        self.assertEqual(pkt.src, gen.CLIENT)

    def test_arp_decode(self):
        arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1) + \
            gen.CLIENT_MAC + gen._ip_bytes("192.168.1.50") + \
            b"\x00" * 6 + gen._ip_bytes("192.168.1.1")
        frame = gen.eth(b"\xff" * 6, gen.CLIENT_MAC, 0x0806, arp)
        pkt = ps.decode_frame(0.0, frame, 1, False)
        self.assertEqual(pkt.proto, "arp")
        self.assertEqual(pkt.arp["sender_ip"], "192.168.1.50")

    def test_dhcp_parse(self):
        dhcp = bytearray(240)
        dhcp[0] = 1
        struct.pack_into(">I", dhcp, 4, 0xAABBCCDD)
        dhcp[28:34] = gen.CLIENT_MAC
        dhcp[236:240] = b"\x63\x82\x53\x63"
        dhcp += bytes([53, 1, 1, 12, 4]) + b"host" + bytes([255])
        info = ps.parse_dhcp(bytes(dhcp))
        self.assertEqual(info["message_type"], "DISCOVER")
        self.assertEqual(info["hostname"], "host")

    def test_malformed_frame_flagged_not_dropped(self):
        pkt = ps.decode_frame(0.0, b"\x00\x01\x02", 1, False)
        self.assertTrue(pkt.malformed)


class TestRedaction(unittest.TestCase):
    def test_password_value_redacted(self):
        out = ps.redact("POST /login password=hunter2&x=1")
        self.assertNotIn("hunter2", out)
        self.assertIn("[REDACTED]", out)

    def test_basic_auth_redacted(self):
        out = ps.redact("Authorization: Basic dXNlcjpwYXNz")
        self.assertNotIn("dXNlcjpwYXNz", out)

    def test_sample_output_never_leaks_fake_password(self):
        pkts = [ps.decode_frame(gen.BASE_TS + off, fr, 1, False)
                for off, fr in gen.build_packets()]
        result = ps.analyze(pkts)
        blob = ps.format_text(result, "sample.pcap") + json.dumps(result)
        self.assertNotIn("FAKE-SAMPLE-PASSWORD", blob)


class TestFindings(unittest.TestCase):
    def setUp(self):
        self.pkts = [ps.decode_frame(gen.BASE_TS + off, fr, 1, False)
                     for off, fr in gen.build_packets()]
        self.result = ps.analyze(self.pkts)
        self.rules = {f["rule"] for f in self.result["findings"]}

    def test_port_scan_finding(self):
        self.assertIn("PS-001", self.rules)

    def test_plaintext_credential_finding(self):
        self.assertIn("PS-003", self.rules)

    def test_cleartext_http_finding(self):
        self.assertIn("PS-004", self.rules)

    def test_beaconing_finding(self):
        self.assertIn("PS-005", self.rules)

    def test_scan_threshold_respected(self):
        result = ps.analyze(self.pkts, scan_threshold=25)
        self.assertNotIn("PS-001", {f["rule"] for f in result["findings"]})

    def test_dns_tunneling_long_label(self):
        name = "a" * 40 + ".example.com"
        frame = gen.frame_udp(gen.CLIENT, gen.DNS_SERVER, 5353, 53,
                              gen.dns_query(name))
        pkt = ps.decode_frame(0.0, frame, 1, False)
        findings = ps.run_findings([pkt], [])
        self.assertIn("PS-002", {f["rule"] for f in findings})

    def test_dns_tunneling_txt_heavy(self):
        pkts = []
        for i in range(6):
            frame = gen.frame_udp(gen.CLIENT, gen.DNS_SERVER, 5353, 53,
                                  gen.dns_query(f"x{i}.tunnel.example.com",
                                                qtype=16))
            pkts.append(ps.decode_frame(float(i), frame, 1, False))
        findings = ps.run_findings(pkts, [])
        self.assertIn("PS-002", {f["rule"] for f in findings})

    def test_large_outbound_finding(self):
        big = gen.frame_tcp(gen.CLIENT, gen.SERVER, 40000, 443, 0x18,
                            b"A" * 60000)
        pkts = [ps.decode_frame(float(i), big, 1, False) for i in range(20)]
        findings = ps.run_findings(pkts, [], large_bytes=1_000_000)
        self.assertIn("PS-006", {f["rule"] for f in findings})

    def test_arp_conflict_finding(self):
        def arp_frame(mac):
            arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + mac + \
                gen._ip_bytes("192.168.1.1") + gen.CLIENT_MAC + \
                gen._ip_bytes(gen.CLIENT)
            return gen.eth(gen.CLIENT_MAC, mac, 0x0806, arp)

        pkts = [ps.decode_frame(0.0, arp_frame(gen.SERVER_MAC), 1, False),
                ps.decode_frame(1.0, arp_frame(bytes.fromhex("66778899aabb")),
                                1, False)]
        findings = ps.run_findings(pkts, [])
        self.assertIn("PS-007", {f["rule"] for f in findings})

    def test_ftp_pass_finding_redacted(self):
        frame = gen.frame_tcp(gen.CLIENT, gen.SERVER, 40000, 21, 0x18,
                              b"PASS s3cr3t-value\r\n")
        pkt = ps.decode_frame(0.0, frame, 1, False)
        findings = ps.run_findings([pkt], [])
        ps003 = [f for f in findings if f["rule"] == "PS-003"]
        self.assertTrue(ps003)
        self.assertNotIn("s3cr3t-value", ps003[0]["evidence"])

    def test_clean_traffic_no_findings(self):
        frame = gen.frame_udp(gen.CLIENT, gen.DNS_SERVER, 5353, 53,
                              gen.dns_query("example.com"))
        pkt = ps.decode_frame(0.0, frame, 1, False)
        self.assertEqual(ps.run_findings([pkt], []), [])


class TestAnalysisAndCLI(unittest.TestCase):
    def setUp(self):
        self.pkts = [ps.decode_frame(gen.BASE_TS + off, fr, 1, False)
                     for off, fr in gen.build_packets()]

    def test_flow_table(self):
        flows = ps.build_flows(self.pkts)
        http_flow = next(f for f in flows if f.bport == 80)
        self.assertGreaterEqual(http_flow.packets_ab, 2)
        self.assertGreater(http_flow.bytes_ab, 0)

    def test_protocol_breakdown(self):
        result = ps.analyze(self.pkts)
        self.assertIn("tcp", result["protocols"])
        self.assertIn("udp", result["protocols"])

    def test_inventories(self):
        result = ps.analyze(self.pkts)
        self.assertEqual(result["dns_domains"][0]["domain"], "example.com")
        self.assertEqual(result["http_hosts"][0]["host"], "example.com")
        self.assertEqual(result["tls_sni"][0]["sni"], "example.com")

    def test_filter_host(self):
        out = ps.apply_filters(self.pkts, host=gen.LAN_HOST)
        self.assertTrue(out)
        self.assertTrue(all(p.dst == gen.LAN_HOST for p in out))

    def test_filter_port(self):
        out = ps.apply_filters(self.pkts, port=443)
        self.assertEqual(len(out), 1)

    def test_filter_proto_dns(self):
        out = ps.apply_filters(self.pkts, proto="dns")
        self.assertEqual(len(out), 2)

    def test_top_limit(self):
        result = ps.analyze(self.pkts, top=2)
        self.assertLessEqual(len(result["flows"]), 2)

    def test_cli_exit_1_on_findings(self):
        path = write_tmp(classic_pcap(gen.build_packets()))
        with redirect_stdout(io.StringIO()):
            code = ps.main([path])
        self.assertEqual(code, 1)

    def test_cli_exit_0_on_clean(self):
        frame = gen.frame_udp(gen.CLIENT, gen.DNS_SERVER, 5353, 53,
                              gen.dns_query("example.com"))
        path = write_tmp(classic_pcap([(0.0, frame)]))
        with redirect_stdout(io.StringIO()):
            code = ps.main([path])
        self.assertEqual(code, 0)

    def test_cli_exit_2_on_bad_file(self):
        path = write_tmp(b"junk")
        with redirect_stderr(io.StringIO()):
            code = ps.main([path])
        self.assertEqual(code, 2)

    def test_cli_exit_2_on_no_args(self):
        with redirect_stderr(io.StringIO()):
            code = ps.main([])
        self.assertEqual(code, 2)

    def test_cli_json_output(self):
        path = write_tmp(classic_pcap(gen.build_packets()))
        buf = io.StringIO()
        with redirect_stdout(buf):
            ps.main([path, "--json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(data["tool"], "PcapSeeker")
        self.assertGreater(data["packet_count"], 0)
        self.assertTrue(data["findings"])

    def test_cli_version(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                ps.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("PcapSeeker 1.0.0", buf.getvalue())

    def test_disclaimer_in_text_output(self):
        result = ps.analyze(self.pkts)
        self.assertIn("AUTHORIZED USE ONLY",
                      ps.format_text(result, "x.pcap"))


if __name__ == "__main__":
    unittest.main()
