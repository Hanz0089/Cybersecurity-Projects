"""Command-line entry point and report exporters for ICS Discovery."""

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from analysis import analyze
from capture import CaptureError, read_capture
from dashboard import write_html

GROUPS = ("observed_facts", "calculated_statistics", "inferred_information")


def tables(report):
    yield "report_metadata", [report["metadata"] | {"schema_version": report["schema_version"]}]
    for group in GROUPS:
        for name, data in report[group].items():
            rows = data if isinstance(data, list) else [data]
            yield name, [{"evidence_type": group, **row} for row in rows]


def cell(value):
    if value is None:
        return ""
    if isinstance(value, (list, tuple, dict)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def csv_cell(value):
    if isinstance(value, str) and (
        value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n"))
    ):
        return "'" + value
    return cell(value)


def headers(rows):
    return list(dict.fromkeys(key for row in rows for key in row))


def write_reports(report, destination, formats):
    destination.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".ics-discovery-", dir=destination) as temporary:
        staging = Path(temporary)
        if "json" in formats:
            with (staging / "report.json").open("w", encoding="utf-8") as stream:
                json.dump(report, stream, indent=2, ensure_ascii=False)
                stream.write("\n")
        if "html" in formats:
            write_html(staging / "report.html", report)
        if "csv" in formats:
            for name, rows in tables(report):
                columns = headers(rows) or ["evidence_type"]
                with (staging / f"{name}.csv").open("w", encoding="utf-8", newline="") as stream:
                    writer = csv.writer(stream)
                    writer.writerow(columns)
                    writer.writerows([csv_cell(row.get(column)) for column in columns] for row in rows)
        for file in sorted(staging.iterdir()):
            file.replace(destination / file.name)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Analyze a local PCAP or PCAPNG file with TShark.")
    parser.add_argument("capture", type=Path, help="Local capture file")
    parser.add_argument("-o", "--output-dir", type=Path, default=Path("reports"))
    parser.add_argument("-f", "--format", action="append", choices=("json", "csv", "html"),
                        help="Repeat to select multiple formats. Defaults to all three.")
    parser.add_argument("--manuf-file", type=Path, help="Optional local Wireshark-format manufacturer file")
    args = parser.parse_args(argv)
    try:
        version, frames, warnings, registry = read_capture(args.capture, args.manuf_file)
        report = analyze(args.capture.name, version, frames, warnings, registry)
        write_reports(report, args.output_dir, args.format or ("json", "csv", "html"))
    except (CaptureError, OSError, ValueError, ArithmeticError, subprocess.CalledProcessError) as error:
        print(f"ICS Discovery: {error}", file=sys.stderr)
        return 1
    print(f"Analyzed {len(frames)} frames. Reports written to {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
