"""Summarize decoded frames and attach evidence to protocol role estimates."""

import re
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from ipaddress import ip_address

from capture import RETRANSMISSION_FIELDS
from vendors import vendor_estimates


def utc(value):
    if value is None:
        return None
    seconds = int(value // 1)
    if value < seconds:
        seconds -= 1
    timestamp = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    fraction = f"{value - seconds:.9f}"[1:].rstrip("0").rstrip(".")
    return f"{timestamp}{fraction}Z"


def span(times):
    present = [time for time in times if time is not None]
    return {
        "first_seen_utc": utc(min(present)) if present else None,
        "last_seen_utc": utc(max(present)) if present else None,
    }


def destination_kind(address):
    if ":" in address and len(address.split(":")) == 6 and all(
        len(part) == 2 for part in address.split(":")
    ):
        if address.lower() == "ff:ff:ff:ff:ff:ff":
            return "broadcast"
        return "multicast" if int(address[:2], 16) & 1 else "unicast"
    if address == "255.255.255.255":
        return "broadcast"
    return "multicast" if ip_address(address).is_multicast else "unicast"


def single(frame, field):
    value = frame.get(field)
    return value if value and "," not in value else None


def repeated_field(frame, field):
    return [int(value) for value in frame.get(field, "").split(",") if value]


def dhcp_hostname(frame, source_macs):
    mac = single(frame, "dhcp.hw.mac_addr")
    raw = single(frame, "@dhcp.option.hostname")
    if single(frame, "dhcp.type") != "1" or source_macs != [mac] or not raw:
        return None
    try:
        hostname = bytes.fromhex(raw.replace(":", "")).decode("ascii").rstrip(".")
    except ValueError:
        return None
    if not 0 < len(hostname) <= 253 or not all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in hostname.split(".")
    ):
        return None
    return hostname


def retransmission_statistics(rows):
    flagged = [row for row in rows if row["tcp_retransmission_flags"]]
    flags = Counter(flag for row in flagged for flag in row["tcp_retransmission_flags"])
    payload_lengths = [row["tcp_payload_length"] for row in flagged if row["tcp_payload_length"] is not None]
    payload_total = sum(payload_lengths) if payload_lengths or not flagged else None
    return {
        "tcp_frames": len(rows), "suspected_retransmission_frames": len(flagged),
        "percent_of_tcp_frames": 100 * len(flagged) / len(rows) if rows else None,
        "suspected_retransmission_captured_frame_bytes": sum(row["captured_bytes"] for row in flagged),
        "reported_retransmission_tcp_payload_bytes": payload_total,
        "flagged_frames_without_tcp_payload_length": len(flagged) - len(payload_lengths),
        **{label + "_frames": flags[label] for label in RETRANSMISSION_FIELDS},
    }


def analyze(filename, version, frames, warnings, registry=None):
    observations = []
    hostname_claims = []
    inventory = {}
    devices = {}
    protocols = Counter()
    protocol_bytes = Counter()
    conversations = {}
    modbus_frames = {}
    roles = {}
    all_times = []
    total_bytes = 0
    malformed = 0
    truncated = 0

    for frame in frames:
        number = int(frame["frame.number"])
        time = Decimal(frame["frame.time_epoch"]) if frame["frame.time_epoch"] else None
        length = int(frame["frame.cap_len"])
        protocol_stack = [layer for layer in frame["frame.protocols"].split(":") if layer]
        layers = sorted(set(protocol_stack))
        vlans = tuple(filter(None, frame["vlan.id"].split(",")))
        interface = frame["frame.interface_id"] or None
        all_times.append(time)
        total_bytes += length
        is_malformed = bool(frame["_ws.malformed"])
        is_truncated = length < int(frame["frame.len"])
        malformed += is_malformed
        truncated += is_truncated
        protocols.update(layers)
        protocol_bytes.update(dict.fromkeys(layers, length))

        endpoints = {}
        for side in ("src", "dst"):
            for family, prefix in (("mac", "eth"), ("ipv4", "ip"), ("ipv6", "ipv6")):
                endpoints[side, family] = [
                    address for address in frame[f"{prefix}.{side}"].split(",") if address
                ]

        ids = {}
        for (side, family), addresses in endpoints.items():
            for address in addresses:
                key = (interface, vlans, family, address)
                if key not in inventory:
                    inventory[key] = {
                        "endpoint_id": f"endpoint-{len(inventory) + 1}", "address": address,
                        "address_type": family, "interface_id": interface, "vlans": vlans,
                        "address_kind": destination_kind(address),
                    }
                ids[side, family, address] = inventory[key]["endpoint_id"]

        hostname = dhcp_hostname(frame, endpoints["src", "mac"])
        if hostname:
            client_mac = endpoints["src", "mac"][0]
            hostname_claims.append({
                "endpoint_id": ids["src", "mac", client_mac], "mac": client_mac,
                "hostname": hostname, "source": "DHCP option 12", "frame": number,
                "timestamp_utc": utc(time),
            })

        for endpoint_id in set(ids.values()):
            device = devices.setdefault(endpoint_id, {"times": [], "protocols": set()})
            device["times"].append(time)
            device["protocols"].update(layers)

        # Only pair addresses from a simple Ethernet/IP stack.
        associations = []
        for side in ("src", "dst"):
            macs = endpoints[side, "mac"]
            addresses = [(family, address) for family in ("ipv4", "ipv6")
                         for address in endpoints[side, family]]
            if len(macs) == len(addresses) == 1:
                family, address = addresses[0]
                if (destination_kind(macs[0]) == destination_kind(address) == "unicast"
                        and not ip_address(address).is_unspecified):
                    associations.append({
                        "mac_endpoint_id": ids[side, "mac", macs[0]],
                        "ip_endpoint_id": ids[side, family, address],
                    })

        ip_layers = sum(
            len(endpoints[side, family])
            for side in ("src", "dst") for family in ("ipv4", "ipv6")
        )
        # An encapsulated frame can expose multiple unrelated endpoint pairs.
        if ip_layers > 2:
            source, destination = None, None
        else:
            source, destination = (
                next((ids[side, family, values[0]] for family in ("ipv4", "ipv6", "mac")
                      if len(values := endpoints[side, family]) == 1), None)
                for side in ("src", "dst")
            )

        transport = None
        ports = (None, None)
        for candidate in ("tcp", "udp"):
            if candidate in layers:
                ports = tuple(single(frame, f"{candidate}.{side}port") for side in ("src", "dst"))
                transport = candidate
                break

        transaction = tuple(single(frame, name) for name in (
            "tcp.stream", "mbtcp.trans_id", "mbtcp.unit_id", "modbus.func_code",
        ))
        linked_request = single(frame, "modbus.request_frame")
        payload_length = single(frame, "tcp.len")
        rto_frame = single(frame, "tcp.analysis.rto_frame")
        observations.append({
            "frame": number, "timestamp_utc": utc(time), "captured_bytes": length,
            "protocols": layers, "protocol_stack": protocol_stack,
            "undecoded_data": "data" in layers,
            "undecoded_data_lengths": [int(value) for value in frame.get("data.len", "").split(",") if value],
            "tcp_payload_length": int(payload_length) if payload_length else None,
            "tcp_retransmission_reference_frame": int(rto_frame) if rto_frame else None,
            "tcp_retransmission_flags": [
                label for label, field in RETRANSMISSION_FIELDS.items() if frame.get(field)
            ],
            "source_endpoints": list(dict.fromkeys(
                identifier for (side, _, _), identifier in ids.items() if side == "src"
            )), "destination_endpoints": list(dict.fromkeys(
                identifier for (side, _, _), identifier in ids.items() if side == "dst"
            )), "address_associations": associations, "transport": transport,
            "source_port": int(ports[0]) if ports[0] else None,
            "destination_port": int(ports[1]) if ports[1] else None,
            "tcp_stream": transaction[0], "modbus_transaction_id": transaction[1],
            "modbus_unit_id": transaction[2], "modbus_function": transaction[3],
            "modbus_request_frame": int(linked_request) if linked_request else None,
            "modbus_transaction_ids": repeated_field(frame, "mbtcp.trans_id"),
            "modbus_unit_ids": repeated_field(frame, "mbtcp.unit_id"),
            "modbus_functions": repeated_field(frame, "modbus.func_code"),
            "modbus_request_frames": repeated_field(frame, "modbus.request_frame"),
            "modbus_exception_codes": repeated_field(frame, "modbus.exception_code"),
            "tcp_reset": any(value in {"1", "true"} for value in
                             frame.get("tcp.flags.reset", "").lower().split(",")),
            "malformed": is_malformed, "truncated": is_truncated,
        })
        if not source or not destination:
            continue
        origin = (source, int(ports[0]) if ports[0] else -1)
        target = (destination, int(ports[1]) if ports[1] else -1)
        left, right = sorted((origin, target))
        key = (transport, left, right)
        conversation = conversations.setdefault(key, {"times": [], "frames": [0, 0], "bytes": [0, 0]})
        direction = int(origin != left)
        conversation["times"].append(time)
        conversation["frames"][direction] += 1
        conversation["bytes"][direction] += length

        if ({"mbtcp", "modbus"}.issubset(layers) and all(transaction)
                and all(ports) and origin != target
                and all("," not in frame[field] for field in (
                    "mbtcp.trans_id", "mbtcp.unit_id", "modbus.func_code", "modbus.request_frame",
                ))):
            if linked_request:
                request = modbus_frames.get(int(linked_request))
                if request and request[:3] == (target, origin, transaction):
                    for endpoint, role in ((target, "modbus_client"), (origin, "modbus_server")):
                        evidence = roles.setdefault((endpoint[0], role), set())
                        evidence.update((int(linked_request), number))
            else:
                modbus_frames[number] = (origin, target, transaction)

    counts = len(frames)
    present_times = [time for time in all_times if time is not None]
    tcp_rows = [row for row in observations if "tcp" in row["protocols"]]
    streams = {}
    for row in tcp_rows:
        streams.setdefault(row["tcp_stream"], []).append(row)
    undecoded = [row for row in observations if row["undecoded_data"]]
    statistics = {
        "tcp_retransmission_statistics": retransmission_statistics(tcp_rows),
        "tcp_retransmissions_by_stream": [
            {"tcp_stream": stream, **retransmission_statistics(rows)}
            for stream, rows in streams.items()
        ],
        "undecoded_data_statistics": {
            "frames_with_undecoded_data": len(undecoded),
            "reported_data_bytes": sum(sum(row["undecoded_data_lengths"]) for row in undecoded),
            "frames_without_reported_length": sum(not row["undecoded_data_lengths"] for row in undecoded),
        },
        "capture_summary": {
            **span(all_times), "duration_seconds": float(max(present_times) - min(present_times))
            if present_times else None, "frame_count": counts, "captured_bytes": total_bytes,
            "truncated_frames": truncated, "malformed_frames": malformed,
        },
        "device_statistics": [
            {"endpoint_id": endpoint, **span(data["times"]),
             "frame_count": len(data["times"]), "protocols": sorted(data["protocols"])}
            for endpoint, data in devices.items()
        ],
        "protocol_statistics": [
            {"protocol": layer, "frame_count": protocols[layer],
             "percent_of_frames": 100 * protocols[layer] / counts,
             "captured_bytes": protocol_bytes[layer]}
            for layer in sorted(protocols)
        ],
        "communications": [
            {"transport": transport, "endpoint_a": left[0], "endpoint_b": right[0],
             "port_a": left[1] if left[1] >= 0 else None,
             "port_b": right[1] if right[1] >= 0 else None,
             "a_to_b_frames": data["frames"][0], "b_to_a_frames": data["frames"][1],
             "a_to_b_bytes": data["bytes"][0], "b_to_a_bytes": data["bytes"][1],
             **span(data["times"])}
            for (transport, left, right), data in conversations.items()
        ],
    }
    for count, label in ((truncated, "truncated"), (malformed, "malformed")):
        if count:
            warnings.append(f"{count} {label} frames can limit analysis.")
    times_by_frame = {entry["frame"]: entry["timestamp_utc"] for entry in observations}
    estimates = [
        {"endpoint_id": endpoint, "role": role, "confidence": "high",
         "rule_id": "modbus-linked-exchange",
         "rationale": "TShark linked a decoded Modbus/TCP response to a matching request.",
         "limitation": "Protocol role in this capture. Physical device type is undetermined.",
         "evidence": [{"frame": number, "timestamp_utc": times_by_frame[number]}
                      for number in sorted(numbers)]}
        for (endpoint, role), numbers in sorted(roles.items())
    ]
    known = {endpoint for endpoint, _ in roles}
    estimates.extend(
        {"endpoint_id": row["endpoint_id"], "role": "unknown", "confidence": None,
         "rule_id": None, "rationale": "No corroborated Modbus/TCP exchange for this endpoint.",
         "limitation": "The capture may contain partial or one-sided traffic.", "evidence": []}
        for row in inventory.values()
        if row["endpoint_id"] not in known and row["address_kind"] == "unicast"
    )
    return {
        "schema_version": 1,
        "metadata": {
            "capture": filename, "tshark_version": version, "tshark_options": ["-n", "-2", "-r"],
            "warnings": warnings,
            "counting": "Each layer counts matching frames and their full captured lengths once. "
                        "Rows overlap. These bytes include headers and payload from other layers.",
            "byte_counting": "Protocol-layer measurements require decoded length fields. "
                             "TCP payload lengths exclude headers, and generic Data lengths describe "
                             "only the bytes reported by that dissector.",
        },
        "observed_facts": {
            "endpoints": list(inventory.values()), "frames": observations,
            "hostname_claims": hostname_claims,
        },
        "calculated_statistics": statistics,
        "inferred_information": {
            "device_role_estimates": estimates,
            "mac_vendor_estimates": list(vendor_estimates(inventory.values(), registry or {})),
        },
    }
