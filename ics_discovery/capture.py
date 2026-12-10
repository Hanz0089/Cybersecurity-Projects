"""Read normalized fields from offline TShark output."""

import shutil
import subprocess
from pathlib import Path

from vendors import load_registry

RETRANSMISSION_FIELDS = {
    "retransmission": "tcp.analysis.retransmission",
    "fast_retransmission": "tcp.analysis.fast_retransmission",
    "spurious_retransmission": "tcp.analysis.spurious_retransmission",
}

FIELDS = (
    "frame.number", "frame.time_epoch", "frame.cap_len", "frame.len",
    "frame.interface_id", "frame.protocols", "eth.src", "eth.dst",
    "vlan.id", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.stream", "mbtcp.trans_id", "mbtcp.unit_id", "modbus.func_code",
    "modbus.request_frame", "_ws.malformed", "modbus.exception_code", "tcp.flags.reset",
    "data.len", *RETRANSMISSION_FIELDS.values(), "tcp.len", "tcp.analysis.rto_frame",
    "dhcp.type", "dhcp.hw.mac_addr", "@dhcp.option.hostname",
)
MAGIC = {
    bytes.fromhex(value) for value in (
        "a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a",
    )
}


class CaptureError(Exception):
    """A capture could not be analyzed."""


def read_capture(path: Path, manuf_path=None):
    if path.suffix.lower() not in {".pcap", ".pcapng"} or not path.is_file():
        raise CaptureError("Expected an existing .pcap or .pcapng file.")
    with path.open("rb") as stream:
        if stream.read(4) not in MAGIC:
            raise CaptureError("Input does not have a recognized PCAP or PCAPNG header.")

    executable = shutil.which("tshark")
    if executable is None:
        raise CaptureError("TShark was not found on PATH. Install Wireshark's TShark CLI.")
    version = subprocess.run(
        [executable, "--version"], capture_output=True, encoding="utf-8",
        errors="replace", check=True,
    ).stdout.splitlines()[0]
    command = [
        executable, "-n", "-2", "-r", str(path.resolve()), "-T", "fields",
        "-E", "occurrence=a", "-E", "aggregator=,",
    ]
    for field in FIELDS:
        command.extend(("-e", field))
    result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace")
    if result.returncode:
        raise CaptureError(f"TShark could not decode the capture. {result.stderr.strip()}")

    frames = []
    for line in result.stdout.splitlines():
        columns = line.split("\t")
        if len(columns) != len(FIELDS):
            raise CaptureError("Unexpected field output from TShark.")
        frames.append(dict(zip(FIELDS, columns)))
    warnings = result.stderr.splitlines()
    registry = load_registry(executable, warnings, manuf_path) if manuf_path is not None or any(
        frame["eth.src"] or frame["eth.dst"] for frame in frames
    ) else {}
    return version, frames, warnings, registry
