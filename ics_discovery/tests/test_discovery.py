"""End-to-end tests using capture bytes written locally without network traffic."""

import csv
import json
import shutil
import struct
import tempfile
import unittest
from ipaddress import IPv6Address
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from ics_discovery import csv_cell, main
from vendors import load_registry, vendor_estimates


def packet(payload, response=False, sequence=1, ack=1, flags=0x18):
    client_mac = bytes.fromhex("020000000001")
    server_mac = bytes.fromhex("020000000002")
    client_ip = bytes((192, 0, 2, 1))
    server_ip = bytes((192, 0, 2, 2))
    source, destination = (502, 40000) if response else (40000, 502)
    ethernet = (client_mac + server_mac if response else server_mac + client_mac) + b"\x08\x00"
    ipv4 = struct.pack("!BBHHHBBH", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0)
    ipv4 += server_ip + client_ip if response else client_ip + server_ip
    tcp = struct.pack("!HHIIBBHHH", source, destination, sequence, ack, 0x50, flags, 8192, 0, 0)
    return ethernet + ipv4 + tcp + payload


def dhcp_discover(hostname, client_mac=bytes.fromhex("0011223f0001")):
    ethernet = bytes.fromhex("ffffffffffff0011223f00010800")
    bootp = struct.pack("!BBBBIHH", 1, 1, 6, 0, 1, 0, 0x8000)
    bootp += bytes(16) + client_mac.ljust(16, bytes(1)) + bytes(192)
    bootp += bytes.fromhex("63825363")
    bootp += bytes((53, 1, 1, 12, len(hostname))) + hostname + bytes((255,))
    ipv4 = struct.pack("!BBHHHBBH", 0x45, 0, 28 + len(bootp), 0, 0, 64, 17, 0)
    ipv4 += bytes.fromhex("00000000ffffffff")
    udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0)
    return ethernet + ipv4 + udp + bootp


def pcap(frames, extra_wire_bytes=0):
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return header + b"".join(
        struct.pack("<IIII", 1700000000 + index, 123456, len(frame), len(frame) + extra_wire_bytes)
        + frame for index, frame in enumerate(frames)
    )


def pcapng(frames):
    def block(kind, body):
        size = len(body) + 12
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    section = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interface = block(1, struct.pack("<HHI", 1, 0, 65535))
    enhanced_packets = []
    for index, frame in enumerate(frames):
        epoch = (1700000000 + index) * 1_000_000 + 123456
        header = struct.pack("<IIIII", 0, epoch >> 32, epoch & 0xFFFFFFFF, len(frame), len(frame))
        enhanced_packets.append(block(6, header + frame + bytes(-len(frame) % 4)))
    return section + interface + b"".join(enhanced_packets)


REQUEST = bytes.fromhex("000100000006010300000001")
RESPONSE = bytes.fromhex("000100000005010302002a")


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.output = self.directory / "output"

    def run_cli(self, name, content, *options):
        capture = self.directory / name
        capture.write_bytes(content)
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as stderr:
            status = main([str(capture), "-o", str(self.output), *options])
        return status, stderr.getvalue()

    def report(self):
        return json.loads((self.output / "report.json").read_text())

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_modbus_exchange_in_both_capture_formats(self):
        frames = [packet(REQUEST), packet(RESPONSE, response=True, ack=1 + len(REQUEST))]
        for suffix, encode in (("pcap", pcap), ("pcapng", pcapng)):
            with self.subTest(suffix=suffix):
                status, stderr = self.run_cli(f"<demo>.{suffix}", encode(frames))
                self.assertEqual(status, 0, stderr)
                report = self.report()
                stats = report["calculated_statistics"]
                self.assertEqual(stats["capture_summary"]["duration_seconds"], 1)
                self.assertEqual(stats["capture_summary"]["captured_bytes"], sum(map(len, frames)))
                self.assertEqual(len(report["observed_facts"]["endpoints"]), 4)
                self.assertEqual(len(report["observed_facts"]["frames"][0]["address_associations"]), 2)
                self.assertEqual(stats["communications"][0]["a_to_b_frames"], 1)
                self.assertEqual(stats["communications"][0]["b_to_a_frames"], 1)
                protocols = {row["protocol"]: row["frame_count"] for row in stats["protocol_statistics"]}
                self.assertEqual(protocols["modbus"], 2)
                roles = {row["role"]: row for row in report["inferred_information"]["device_role_estimates"]}
                for role in ("modbus_client", "modbus_server"):
                    self.assertEqual([item["frame"] for item in roles[role]["evidence"]], [1, 2])
                with (self.output / "device_role_estimates.csv").open(newline="") as stream:
                    rows = {row["role"]: row for row in csv.DictReader(stream)}
                self.assertEqual(json.loads(rows["modbus_client"]["evidence"]),
                                 roles["modbus_client"]["evidence"])
                page = (self.output / "report.html").read_text()
                self.assertIn("&lt;demo&gt;", page)
                for label in ("Observed facts", "Calculated statistics", "Inferred information"):
                    self.assertIn(label, page)
                self.assertIn("Modbus client", page)
                self.assertIn("confidence-high", page)
                self.assertIn('<progress max="100"', page)
                self.assertIn("<details>", page)
                self.assertLess(page.index('<section id="summary"'), page.index('<section id="inventory"'))
                self.assertLess(page.index('<section id="security"'), page.index('<section id="investigation"'))

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_port_without_payload_and_one_sided_request(self):
        for frame, expected_modbus in ((packet(b"", flags=2), False), (packet(REQUEST), True)):
            status, stderr = self.run_cli("partial.pcap", pcap([frame]), "-f", "json")
            self.assertEqual(status, 0, stderr)
            report = self.report()
            observed = report["observed_facts"]["frames"][0]["protocols"]
            self.assertEqual("modbus" in observed, expected_modbus)
            self.assertTrue(all(row["role"] == "unknown"
                                for row in report["inferred_information"]["device_role_estimates"]))
            self.assertFalse((self.output / "report.html").exists())

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_empty_truncated_and_corrupted_captures(self):
        self.assertEqual(self.run_cli("empty.pcap", pcap([]))[0], 0)
        self.assertIsNone(self.report()["calculated_statistics"]["capture_summary"]["duration_seconds"])
        self.assertEqual(self.run_cli("truncated.pcap", pcap([packet(b"")], 10))[0], 0)
        self.assertEqual(self.report()["calculated_statistics"]["capture_summary"]["truncated_frames"], 1)
        previous = (self.output / "report.json").read_bytes()
        status, stderr = self.run_cli("broken.pcap", pcap([packet(b"")])[:-3])
        self.assertEqual(status, 1)
        self.assertIn("could not decode", stderr)
        self.assertEqual((self.output / "report.json").read_bytes(), previous)

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_ipv6_multicast_and_link_layer_broadcast(self):
        ethernet = bytes.fromhex("33330000000102000000000186dd")
        ipv6 = struct.pack("!IHBB", 6 << 28, 8, 17, 64)
        ipv6 += IPv6Address("2001:db8::1").packed + IPv6Address("ff02::1").packed
        udp = struct.pack("!HHHH", 40000, 40001, 8, 0)
        broadcast = bytes.fromhex("ffffffffffff02000000000188b5") + bytes(46)
        status, stderr = self.run_cli("mixed.pcap", pcap([ethernet + ipv6 + udp, broadcast]))
        self.assertEqual(status, 0, stderr)
        report = self.report()
        endpoints = {row["address"]: row for row in report["observed_facts"]["endpoints"]}
        self.assertEqual(endpoints["ff02::1"]["address_kind"], "multicast")
        self.assertEqual(endpoints["ff:ff:ff:ff:ff:ff"]["address_kind"], "broadcast")
        conversations = report["calculated_statistics"]["communications"]
        self.assertEqual([row["transport"] for row in conversations], ["udp", None])
        self.assertEqual(report["observed_facts"]["frames"][0]["timestamp_utc"],
                         "2023-11-14T22:13:20.123456Z")

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_dashboard_evidences_modbus_exception_and_tcp_reset(self):
        exception = bytes.fromhex("000100000003018302")
        frames = [packet(REQUEST), packet(exception, response=True, ack=1 + len(REQUEST)),
                  packet(b"", flags=4, sequence=1 + len(REQUEST))]
        status, stderr = self.run_cli("exceptions.pcap", pcap(frames))
        self.assertEqual(status, 0, stderr)
        observations = self.report()["observed_facts"]["frames"]
        self.assertEqual(observations[1]["modbus_exception_codes"], [2])
        self.assertTrue(observations[2]["tcp_reset"])
        page = (self.output / "report.html").read_text()
        self.assertIn("Packets with Modbus exceptions: <strong>1</strong>", page)
        self.assertIn("TCP reset packets: <strong>1</strong>", page)
        self.assertIn("View frame references", page)
        with (self.output / "frames.csv").open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(json.loads(rows[1]["modbus_exception_codes"]), [2])

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_real_capture_matches_wireshark_reference(self):
        fixture = (Path(__file__).resolve().parents[1] /
                   "pcaps/ICS-Security-Tools/pcaps/s7/s7-1200-hmi.pcap")
        if not fixture.is_file():
            self.skipTest("Local real-capture fixture is unavailable")
        status, stderr = self.run_cli(fixture.name, fixture.read_bytes())
        self.assertEqual(status, 0, stderr)
        report = self.report()
        stats = report["calculated_statistics"]
        capture = stats["capture_summary"]
        self.assertEqual((capture["frame_count"], capture["captured_bytes"]), (79, 10271))
        protocols = {row["protocol"]: row["frame_count"] for row in stats["protocol_statistics"]}
        self.assertEqual({key: protocols[key] for key in ("tcp", "tpkt", "cotp", "data")},
                         {"tcp": 79, "tpkt": 38, "cotp": 38, "data": 24})
        self.assertFalse({"s7comm", "s7comm_plus"} & protocols.keys())
        retransmissions = stats["tcp_retransmission_statistics"]
        self.assertEqual(retransmissions["suspected_retransmission_frames"], 26)
        self.assertEqual(retransmissions["suspected_retransmission_captured_frame_bytes"], 3043)
        self.assertEqual(retransmissions["reported_retransmission_tcp_payload_bytes"], 1627)
        self.assertEqual(stats["tcp_retransmissions_by_stream"], [{"tcp_stream": "0", **retransmissions}])
        flagged = [row for row in report["observed_facts"]["frames"] if row["tcp_retransmission_flags"]]
        self.assertTrue(all(0 < row["tcp_retransmission_reference_frame"] < row["frame"] for row in flagged))
        self.assertEqual(report["observed_facts"]["hostname_claims"], [])
        self.assertEqual(stats["undecoded_data_statistics"]["reported_data_bytes"], 3958)
        stacks = [row["protocol_stack"] for row in report["observed_facts"]["frames"]]
        self.assertIn(["eth", "ethertype", "ip", "tcp", "tpkt", "cotp", "data"], stacks)
        page = (self.output / "report.html").read_text()
        self.assertIn("Packets with undecoded data: <strong>24", page)
        self.assertIn("Suspected TCP retransmissions: <strong>26", page)
        self.assertIn("Detected industrial protocols</dt><dd>None decoded", page)
        with (self.output / "undecoded_data_statistics.csv").open(newline="") as stream:
            self.assertEqual(next(csv.DictReader(stream))["frames_with_undecoded_data"], "24")

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_passive_dhcp_names_and_local_vendor_file(self):
        registry = self.directory / "manuf"
        registry.write_text("00:11:22:30/28 LocalName Local test vendor # comment\n")
        frames = [dhcp_discover(b"first-name"), dhcp_discover(b"second-name"),
                  dhcp_discover(b"other-client", bytes.fromhex("0011223f0002")),
                  dhcp_discover(b"invalid,name")]
        status, stderr = self.run_cli("dhcp.pcap", pcap(frames), "--manuf-file", str(registry))
        self.assertEqual(status, 0, stderr)
        report = self.report()
        claims = report["observed_facts"]["hostname_claims"]
        self.assertEqual([(row["hostname"], row["frame"]) for row in claims],
                         [("first-name", 1), ("second-name", 2)])
        estimates = report["inferred_information"]["mac_vendor_estimates"]
        self.assertEqual([(row["vendor"], row["source"], row["prefix_length_bits"]) for row in estimates],
                         [("Local test vendor", "Local file: manuf", 28)])
        page = (self.output / "report.html").read_text()
        for label in ("first-name", "second-name", "Local test vendor", "DHCP option 12"):
            self.assertIn(label, page)
        self.assertNotIn("other-client", page)
        with (self.output / "hostname_claims.csv").open(newline="") as stream:
            self.assertEqual([row["hostname"] for row in csv.DictReader(stream)],
                             ["first-name", "second-name"])

    def test_mac_vendor_resolution_uses_most_specific_global_prefix(self):
        with patch("vendors.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ("00:11:22\tShort\tParent vendor\n"
                                       "00:11:22:30/28\tSpecific\tSpecific vendor\n"
                                       "02:11:22\tLocal\tLocal vendor\n")
            registry = load_registry("tshark", [])
        endpoints = [{"endpoint_id": identifier, "address_type": "mac", "address": address}
                     for identifier, address in enumerate(
                         ["00:11:22:3f:00:01", "00:11:22:4f:00:01", "02:11:22:00:00:01",
                          "ff:ff:ff:ff:ff:ff", "00:00:aa:00:00:01"])]
        estimates = list(vendor_estimates(endpoints, registry))
        self.assertEqual([(row["endpoint_id"], row["vendor"], row["matched_prefix"]) for row in estimates],
                         [(0, "Specific vendor", "00:11:22:30/28"), (1, "Parent vendor", "00:11:22")])

    @unittest.skipUnless(shutil.which("tshark"), "TShark is required for integration tests")
    def test_modbus_capture_preserves_multi_message_fields(self):
        fixture = (Path(__file__).resolve().parents[1] /
                   "pcaps/ICS-Security-Tools/pcaps/ModbusTCP/ModbusTCP.pcap")
        if not fixture.is_file():
            self.skipTest("Local Modbus/TCP validation fixture is unavailable")
        status, stderr = self.run_cli(fixture.name, fixture.read_bytes())
        self.assertEqual(status, 0, stderr)
        report = self.report()
        stats = report["calculated_statistics"]
        capture = stats["capture_summary"]
        self.assertEqual((capture["frame_count"], capture["captured_bytes"]), (15387, 1232392))
        self.assertEqual(len(stats["communications"]), 14)
        protocols = {row["protocol"]: row["frame_count"] for row in stats["protocol_statistics"]}
        self.assertEqual((protocols["tcp"], protocols["mbtcp"], protocols["modbus"]), (15387, 11881, 11881))
        frames = report["observed_facts"]["frames"]
        self.assertEqual(sum(len(row["modbus_functions"]) > 1 for row in frames), 2147)
        self.assertEqual(sum(len(row["modbus_functions"]) for row in frames), 15976)
        self.assertEqual(sum(len(row["modbus_request_frames"]) for row in frames), 7983)
        self.assertEqual(stats["tcp_retransmission_statistics"]["suspected_retransmission_frames"], 8)
        roles = report["inferred_information"]["device_role_estimates"]
        self.assertEqual(sum(row["role"] == "modbus_client" for row in roles), 1)
        self.assertEqual(sum(row["role"] == "modbus_server" for row in roles), 13)
        with (self.output / "frames.csv").open(newline="") as stream:
            self.assertTrue(any(len(json.loads(row["modbus_functions"])) > 1 for row in csv.DictReader(stream)))

    def test_validation_and_missing_dependency(self):
        self.assertIn("recognized PCAP", self.run_cli("bad.pcap", b"junk")[1])
        self.assertIn("existing .pcap", self.run_cli("bad.txt", pcap([]))[1])
        with patch("capture.shutil.which", return_value=None):
            self.assertIn("not found on PATH", self.run_cli("valid.pcap", pcap([]))[1])
        self.assertFalse(self.output.exists())

    def test_csv_formula_guard(self):
        self.assertEqual(csv_cell(" =1+1"), "' =1+1")
        self.assertEqual(csv_cell(-1), "-1")


if __name__ == "__main__":
    unittest.main()
