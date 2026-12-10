"""Render the standalone ICS Discovery HTML dashboard."""

from collections import defaultdict
from html import escape

INDUSTRIAL_LAYERS = {
    "mbtcp": "Modbus/TCP", "modbus": "Modbus", "dnp3": "DNP3",
    "enip": "EtherNet/IP", "cip": "CIP", "s7comm": "S7comm", "s7comm_plus": "S7comm Plus",
    "iec60870_104": "IEC 60870-5-104",
    "goose": "IEC 61850 GOOSE", "sv": "IEC 61850 Sampled Values", "mms": "MMS",
    "opcua": "OPC UA", "bacnet": "BACnet", "bacapp": "BACnet",
    "pn_io": "PROFINET IO", "pn_dcp": "PROFINET DCP", "ecat": "EtherCAT", "ecatf": "EtherCAT",
}
SECTIONS = (
    ("summary", "Executive summary"), ("inventory", "Device inventory"),
    ("protocols", "Protocol statistics"), ("communications", "Communication overview"),
    ("industrial", "Industrial protocol insights"), ("security", "Defensive security observations"),
    ("limitations", "Unknown information and analysis limitations"),
    ("investigation", "Final investigation summary"),
)
STYLE = """
:root {
  color-scheme: dark;
  --background: #0b1110; --panel: #121c19; --raised: #182622;
  --border: #2c4239; --text: #edf6f0; --muted: #a8bdb3; --accent: #77efaa;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--background); color: var(--text);
       font: 15px/1.55 system-ui, sans-serif; }
.wrap { max-width: 90rem; margin: auto; padding: 0 clamp(1rem, 4vw, 3rem); }
header { background: linear-gradient(110deg, #172c23, #0e1815 70%);
         border-bottom: 1px solid var(--border); padding: 2.7rem 0 1.5rem; }
h1, h2, h3, p { margin: 0; }
h1 { font-size: clamp(2rem, 5vw, 3.2rem); line-height: 1.1; letter-spacing: -.05em; }
h2 { font-size: clamp(1.25rem, 3vw, 1.55rem); letter-spacing: -.025em; }
h3 { font-size: 1rem; margin: 1rem 0 .45rem; }
p, ul { margin-top: .75rem; }
header p, .muted, small { color: var(--muted); }
header p { overflow-wrap: anywhere; }
nav { display: flex; flex-wrap: wrap; gap: .45rem 1.15rem; margin-top: 1.4rem; }
a { color: var(--accent); text-underline-offset: .2em; }
nav a { font-size: .875rem; }
main { padding-block: 1.5rem 3rem; }
section { background: var(--panel); border: 1px solid var(--border);
          border-radius: 1rem; padding: clamp(.9rem, 2vw, 1.55rem); margin-bottom: 1rem; }
.section-head { display: flex; flex-wrap: wrap; gap: .6rem 1rem; align-items: center;
                justify-content: space-between; margin-bottom: .9rem; }
.tags { display: flex; gap: .35rem; flex-wrap: wrap; }
.tag, .confidence { display: inline-block; border: 1px solid var(--border);
  border-radius: 1rem; padding: .12rem .55rem; font-size: .77rem; font-weight: 650; }
.observed { background: #1c2b34; color: #bce5ff; }
.calculated { background: #193526; color: #adf9c8; }
.inferred { background: #342b1e; color: #ffdda0; }
.confidence { color: var(--muted); }
.confidence-high { background: #193526; color: #adf9c8; }
.metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 10rem), 1fr));
           gap: .65rem; margin: 0; }
.metrics div { min-width: 0; background: var(--raised); border: 1px solid var(--border);
               border-radius: .75rem; padding: .8rem; }
.metrics dt { color: var(--muted); font-size: .85rem; }
.metrics dd { margin: .25rem 0 0; color: var(--accent); font-weight: 720;
              font-size: 1.45rem; overflow-wrap: anywhere; }
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: .65rem; }
table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
caption { text-align: left; padding: .6rem .75rem; color: var(--muted); }
th, td { padding: .58rem .75rem; border-bottom: 1px solid var(--border);
         text-align: left; vertical-align: top; }
thead { background: var(--raised); }
th { color: #c9e2d4; font-size: .85rem; }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:nth-child(even) { background: #15201d; }
progress { display: block; width: 100%; min-width: 5rem; height: .65rem;
           margin-top: .3rem; accent-color: var(--accent); }
details { margin-top: .8rem; padding: .6rem .75rem; border: 1px solid var(--border);
          border-radius: .5rem; }
td details { margin-top: 0; min-width: 9rem; }
details[open] > summary { margin-bottom: .55rem; }
summary { color: var(--accent); cursor: pointer; font-weight: 600; }
code, .address { font: .88em ui-monospace, monospace; overflow-wrap: anywhere; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
"""


def text(value):
    return escape("Unknown" if value is None or value == "" else str(value))


def count(value):
    return f"{value:,}"


def table(columns, rows, empty="No entries in this capture."):
    head = "".join(f'<th scope="col">{text(column)}</th>' for column in columns)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    if not body:
        return f'<p class="muted">{text(empty)}</p>'
    return (f'<div class="table-wrap" tabindex="0" role="region" aria-label="{text(columns[0])} table">'
            f'<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')


def details(label, content):
    return f"<details><summary>{text(label)}</summary>{content}</details>"


def section(stream, index, labels, content):
    anchor, heading = SECTIONS[index]
    tags = "".join(f'<span class="tag {kind}">{label}</span>' for kind, label in labels)
    stream.write(f'<section id="{anchor}" aria-labelledby="{anchor}-heading"><div class="section-head">'
                 f'<h2 id="{anchor}-heading">{heading}</h2><div class="tags">{tags}</div>'
                 f"</div>{content}</section>\n")


OBSERVED = ("observed", "Observed facts")
CALCULATED = ("calculated", "Calculated statistics")
INFERRED = ("inferred", "Inferred information")


def protocol_label(layers):
    names = {INDUSTRIAL_LAYERS[layer] for layer in layers if layer in INDUSTRIAL_LAYERS}
    if "Modbus/TCP" in names:
        names.discard("Modbus")
    return ", ".join(sorted(names))


def address(endpoint, port=None):
    value = endpoint["address"]
    if port is not None:
        value = f"[{value}]:{port}" if endpoint["address_type"] == "ipv6" else f"{value}:{port}"
    context = []
    if endpoint["interface_id"] is not None:
        context.append(f'interface {endpoint["interface_id"]}')
    if endpoint["vlans"]:
        context.append("VLAN " + ", ".join(endpoint["vlans"]))
    if endpoint["address_kind"] != "unicast":
        context.append(endpoint["address_kind"])
    suffix = f'<br><small>{text(" · ".join(context))}</small>' if context else ""
    return f'<span class="address">{text(value)}</span>{suffix}'


def inventory_rows(inventory, endpoints, associations, roles, vendors, hostnames):
    for endpoint in inventory:
        identifier = endpoint["endpoint_id"]
        is_mac = endpoint["address_type"] == "mac"
        macs = associations.get(identifier, {})
        estimates = [row for row in roles[identifier] if row["role"] != "unknown"]
        evidence = [
            f'<li>{address(endpoints[mac_id])} · frame {frame}</li>'
            for mac_id, frame in macs.items()
        ]
        mac_ids = [identifier] if is_mac else macs
        matches = [vendors[key] for key in mac_ids if key in vendors]
        claims = [claim for key in mac_ids for claim in hostnames[key]]
        for match in matches:
            evidence.append(f'<li>{text(match["mac"])} · prefix {text(match["matched_prefix"])} · '
                            f'{text(match["source"])}</li>')
        for claim in claims:
            evidence.append(f'<li>{text(claim["hostname"])} · {text(claim["source"])} from '
                            f'{text(claim["mac"])} · frame {count(claim["frame"])} '
                            f'({text(claim["timestamp_utc"])})</li>')
        for estimate in estimates:
            refs = ", ".join(f'{item["frame"]} ({text(item["timestamp_utc"])})'
                             for item in estimate["evidence"])
            evidence.append(f'<li>{text(estimate["rationale"])} Frames {refs}.</li>')
        role_labels = "<br>".join(text(row["role"].replace("_", " ").replace("modbus", "Modbus"))
                                  for row in estimates)
        confidence = "<br>".join(
            f'<span class="confidence confidence-{text(row["confidence"])}">'
            f'{text(row["confidence"].capitalize())}</span>' for row in estimates
        )
        yield (
            "Unknown" if is_mac else address(endpoint),
            address(endpoint) if is_mac else "<br>".join(address(endpoints[key]) for key in macs) or "Unknown",
            "<br>".join(text(name) for name in dict.fromkeys(match["vendor"] for match in matches))
            or "Unknown",
            "<br>".join(text(name) for name in dict.fromkeys(claim["hostname"] for claim in claims))
            or "Unknown",
            role_labels or "Unknown",
            confidence or '<span class="confidence">Unassessed</span>',
            details("View evidence", "<ul>" + "".join(evidence) + "</ul>") if evidence else "No corroboration",
        )


def protocol_rows(protocols):
    for row in sorted(protocols, key=lambda row: (-row["frame_count"], row["protocol"])):
        percentage = f'{row["percent_of_frames"]:.2f}'
        yield (text(row["protocol"]), count(row["frame_count"]),
               f'{percentage}%<progress max="100" value="{percentage}" '
               f'aria-label="{text(row["protocol"])} share of packets"></progress>',
               count(row["captured_bytes"]))


def communication_rows(communications, endpoints):
    for row in communications:
        outbound = row["a_to_b_bytes"]
        total = outbound + row["b_to_a_bytes"]
        share = 100 * outbound / total if total else 0
        volume = (f'<progress max="100" value="{share:.2f}" aria-label="A to B share of bytes">'
                  f'</progress><small>{share:.1f}% A → B</small>') if total else "No captured bytes"
        yield (
            address(endpoints[row["endpoint_a"]], row["port_a"]),
            address(endpoints[row["endpoint_b"]], row["port_b"]),
            text(row["transport"].upper() if row["transport"] else None),
            f'{count(row["a_to_b_frames"])} · {count(outbound)} B',
            f'{count(row["b_to_a_frames"])} · {count(row["b_to_a_bytes"])} B', volume,
            details("UTC timestamps", f'<p>{text(row["first_seen_utc"])}<br>'
                    f'{text(row["last_seen_utc"])}</p>'),
        )


COMMUNICATION_COLUMNS = (
    "Endpoint A", "Endpoint B", "Transport", "A → B packets · bytes", "B → A packets · bytes",
    "Directional byte share", "Timing",
)


def frame_rows(frames, endpoints):
    for row in frames:
        yield (
            count(row["frame"]), text(row["timestamp_utc"]),
            ", ".join(text(endpoints[key]["address"]) for key in row["source_endpoints"]) or "Unknown",
            ", ".join(text(endpoints[key]["address"]) for key in row["destination_endpoints"]) or "Unknown",
            count(row["captured_bytes"]), text(" → ".join(row.get("protocol_stack", row["protocols"]))),
        )


def write_html(path, report):
    metadata = report["metadata"]
    facts = report["observed_facts"]
    stats = report["calculated_statistics"]
    frames = facts["frames"]
    endpoints = {row["endpoint_id"]: row for row in facts["endpoints"]}
    capture = stats["capture_summary"]
    protocols = stats["protocol_statistics"]
    communications = stats["communications"]
    estimates = report["inferred_information"]["device_role_estimates"]
    vendors = {row["endpoint_id"]: row
               for row in report["inferred_information"].get("mac_vendor_estimates", [])}
    retransmissions = stats["tcp_retransmission_statistics"]
    undecoded = stats["undecoded_data_statistics"]
    hostnames = defaultdict(list)
    for claim in facts.get("hostname_claims", []):
        hostnames[claim["endpoint_id"]].append(claim)
    roles = defaultdict(list)
    for estimate in estimates:
        roles[estimate["endpoint_id"]].append(estimate)
    associations = defaultdict(dict)
    associated_macs = set()
    for frame in frames:
        for pair in frame["address_associations"]:
            mac_id = pair["mac_endpoint_id"]
            associations[pair["ip_endpoint_id"]].setdefault(mac_id, frame["frame"])
            associated_macs.add(mac_id)
    inventory = [row for row in endpoints.values()
                 if row["address_kind"] == "unicast" and row["endpoint_id"] not in associated_macs]
    industrial = protocol_label(row["protocol"] for row in protocols)
    duration = capture["duration_seconds"]
    metrics = (
        ("Capture duration", "Unknown" if duration is None else f"{duration:.9f}".rstrip("0").rstrip(".") + " s"),
        ("Total packets", count(capture["frame_count"])),
        ("Total captured bytes", count(capture["captured_bytes"])),
        ("Discovered endpoints", count(len(inventory))),
        ("Detected industrial protocols", industrial or "None decoded"),
    )

    with path.open("w", encoding="utf-8") as stream:
        stream.write('<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
                     """<meta http-equiv="Content-Security-Policy"
                     content="default-src 'none'; style-src 'unsafe-inline'">"""
                     '<meta name="viewport" content="width=device-width, initial-scale=1">'
                     f'<title>ICS Discovery | Capture report</title><style>{STYLE}</style></head>'
                     '<body><header><div class="wrap"><h1>ICS Discovery</h1>'
                     f'<p>Offline capture report · {text(metadata["capture"])}</p>'
                     '<nav aria-label="Report sections">')
        for anchor, label in SECTIONS:
            stream.write(f'<a href="#{anchor}">{label}</a>')
        stream.write('</nav></div></header><main class="wrap">')

        cards = "".join(f"<div><dt>{label}</dt><dd>{text(value)}</dd></div>" for label, value in metrics)
        section(stream, 0, (OBSERVED, CALCULATED),
                f'<dl class="metrics">{cards}</dl><p class="muted">Capture window (UTC): '
                f'{text(capture["first_seen_utc"])} to {text(capture["last_seen_utc"])}.</p>')

        section(stream, 1, (OBSERVED, INFERRED),
                table(("IP", "MAC", "Inferred MAC vendor", "Claimed hostname", "Suspected role", "Confidence", "Supporting evidence"),
                      inventory_rows(inventory, endpoints, associations, roles, vendors, hostnames), "No unicast endpoints observed.")
                + '<p class="muted">Rows represent unicast IP endpoints and unassociated unicast MAC endpoints. '
                  'A MAC seen with an IP can represent a router hop. Hostnames are DHCP claims linked to '
                  'observed MACs, and multiple claims are preserved.</p>')

        section(stream, 2, (CALCULATED,),
                table(("Decoded layer", "Packets", "Share of capture", "Full-frame captured bytes"), protocol_rows(protocols),
                      "No protocol layers decoded.")
                + f'<p class="muted">{text(metadata["counting"])} {text(metadata["byte_counting"])} '
                  'The Data row counts frames with '
                  'generic undecoded payload.</p>')

        section(stream, 3, (OBSERVED, CALCULATED),
                table(COMMUNICATION_COLUMNS,
                      communication_rows(communications, endpoints), "No endpoint pairs available to summarize."))

        modbus_columns = (
            "modbus_transaction_ids", "modbus_unit_ids", "modbus_functions",
            "modbus_request_frames", "modbus_exception_codes",
        )
        rows = [
            (count(row["frame"]), text(label),
             *(text(", ".join(map(str, row[key]))) for key in modbus_columns))
            for row in frames if (label := protocol_label(row["protocols"]))
        ]
        transport_rows = [
            (text(row["protocol"].upper()), count(row["frame_count"]))
            for row in protocols if row["protocol"] in {"tpkt", "cotp"}
        ]
        transport_details = (
            table(("Decoded transport layer", "Packets"), transport_rows)
            + '<p class="muted">TPKT and COTP carry upper-layer traffic. An S7comm finding requires '
              'an S7comm decode.</p>' if transport_rows else ""
        )
        section(stream, 4, (OBSERVED,),
                f'<p>{text(industrial) if industrial else "No recognized industrial layers were decoded."}</p>'
                + transport_details
                + (details("Decoded industrial frames",
                           table(("Frame", "Decoded protocols", "Modbus transactions", "Units", "Functions",
                                  "Linked request frames", "Exception codes"), rows)
                           + '<p class="muted">Values are listed per field in decoder order. '
                             'Lists can differ in length and do not establish a message-by-message mapping.</p>')
                   if rows else ""))

        one_way = [
            row for row in communications if row["transport"] == "tcp"
            and not (row["a_to_b_frames"] and row["b_to_a_frames"])
            and all(endpoints[row[key]]["address_kind"] == "unicast" for key in ("endpoint_a", "endpoint_b"))
        ]
        signals = (
            ("Malformed packets", [row for row in frames if row.get("malformed")]),
            ("Truncated packets", [row for row in frames if row.get("truncated")]),
            ("TCP reset packets", [row for row in frames if row.get("tcp_reset")]),
            ("Packets with Modbus exceptions", [row for row in frames if row.get("modbus_exception_codes")]),
        )
        security = []
        for label, matching in signals:
            security.append(f'<li>{label}: <strong>{count(len(matching))}</strong>'
                            + (details("View frame references", "<p>" + ", ".join(
                                count(row["frame"]) for row in matching) + "</p>") if matching else "")
                            + "</li>")
        security.append(f'<li>One-direction unicast TCP conversation groups: <strong>{count(len(one_way))}</strong>'
                        + (details("View communication groups",
                                   table(COMMUNICATION_COLUMNS,
                                         communication_rows(one_way, endpoints))) if one_way else "")
                        + "</li>")
        share = retransmissions["percent_of_tcp_frames"]
        kinds = (("Retransmission", "retransmission"), ("Fast", "fast_retransmission"),
                 ("Spurious", "spurious_retransmission"))
        retransmission_rows = (
            (label, count(retransmissions[key + "_frames"])) for label, key in kinds
        )
        retransmission_details = table(("TShark TCP analysis flag", "Packets"), retransmission_rows)
        retransmission_details += table(
            ("Frame", "TCP stream", "TCP analysis flags", "Reference frame", "Reported TCP payload bytes"),
            ((count(row["frame"]), text(row["tcp_stream"]), text(", ".join(row["tcp_retransmission_flags"])),
              text(row["tcp_retransmission_reference_frame"]), text(row["tcp_payload_length"]))
             for row in frames if row["tcp_retransmission_flags"]),
            "No frames flagged.",
        )
        retransmission_details += table(
            ("TCP stream", "TCP packets", "Flagged packets", "Flagged full-frame bytes",
             "Reported flagged TCP payload bytes", "Flagged packets without length"),
            ((text(row["tcp_stream"]), count(row["tcp_frames"]), count(row["suspected_retransmission_frames"]),
              count(row["suspected_retransmission_captured_frame_bytes"]),
              text(row["reported_retransmission_tcp_payload_bytes"]),
              count(row["flagged_frames_without_tcp_payload_length"]))
             for row in stats.get("tcp_retransmissions_by_stream", []) if row["suspected_retransmission_frames"]),
            "No TCP streams with flagged frames.",
        )
        security.append('<li>Suspected TCP retransmissions: '
                        f'<strong>{count(retransmissions["suspected_retransmission_frames"])}</strong>'
                        + (f' · {share:.2f}% of TCP packets' if share is not None else '')
                        + details("Retransmission flags and frames", retransmission_details) + "</li>")
        section(stream, 5, (OBSERVED, CALCULATED), "<ul>" + "".join(security) + "</ul>"
                '<p class="muted">Capture position, timing, or ordinary protocol behavior can explain these '
                'observations. Assess them against capture coverage and the expected network baseline.</p>')

        warnings = metadata["warnings"]
        warning_details = details("Capture and decoder warnings", "<ul>" + "".join(
            f"<li>{text(warning)}</li>" for warning in warnings) + "</ul>") if warnings else ""
        data_details = table(
            ("Frame", "Protocol stack", "Reported data lengths (bytes)"),
            ((count(row["frame"]), text(" → ".join(row["protocol_stack"])),
              text(", ".join(map(str, row["undecoded_data_lengths"]))))
             for row in frames if row["undecoded_data"]),
            "No frames contained a generic Data layer.",
        )
        section(stream, 6, (OBSERVED, CALCULATED, INFERRED),
                f'<p>Packets with undecoded data: <strong>{count(undecoded["frames_with_undecoded_data"])}'
                f'</strong> · {count(undecoded["reported_data_bytes"])} bytes reported by the generic Data dissector. '
                f'{count(undecoded["frames_without_reported_length"])} matching packets had no reported length.</p>'
                + details("Undecoded data frames", data_details)
                + '<ul><li>DHCP hostnames are client claims and can change. MAC vendor matches use offline prefix assignments and can '
                  'reflect a network adapter, virtual interface, or router hop.</li>'
                '<li>Undecoded data counts reflect the generic Data layer. Encrypted or unsupported payload '
                'can be represented differently. TCP retransmission flags are decoder heuristics.</li>'
                '<li>Endpoint counts do not establish a physical device count. '
                'Role estimates describe observed Modbus/TCP behavior.</li>'
                '<li>Capture coverage, truncation, encapsulation, encryption and dissector support affect '
                'visibility. Industrial protocol labels cover recognized decoded layers.</li>'
                '<li>Conversation totals omit frames when usable endpoint pairs cannot be selected. '
                'Protocol detail fields can be unknown when absent.</li></ul>'
                + warning_details + details("Decoder metadata and frame records",
                    f'<p class="muted">{text(metadata["tshark_version"])} · Schema {text(report["schema_version"])}</p>'
                    + table(("Frame", "UTC timestamp", "Sources", "Destinations", "Captured bytes", "Decoded layers"),
                            frame_rows(frames, endpoints))))

        supported = len({row["endpoint_id"] for row in estimates if row["role"] != "unknown"})
        section(stream, 7, (OBSERVED, CALCULATED, INFERRED),
                f'<p><strong>Capture scope:</strong> Packets: {count(capture["frame_count"])}. '
                f'Inventory endpoints: {count(len(inventory))}. Observed communication groups: '
                f'{count(len(communications))}. Industrial protocols: {text(industrial) if industrial else "none decoded"}.</p>'
                f'<p><strong>Role evidence:</strong> {count(supported)} endpoints with corroborated Modbus/TCP roles.</p>'
                f'<p><strong>Defensive review:</strong> {count(len(one_way))} one-direction unicast TCP groups '
                f'and {count(sum(bool(row.get("malformed") or row.get("truncated")) for row in frames))} '
                f'malformed or truncated packets. TShark flagged {count(retransmissions["suspected_retransmission_frames"])} '
                f'suspected TCP retransmissions. {count(undecoded["frames_with_undecoded_data"])} packets contained '
                'undecoded data.</p>')
        stream.write("</main></body></html>\n")
