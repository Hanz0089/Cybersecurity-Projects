"""Resolve globally administered MAC prefixes against offline registries."""

import subprocess


def parse_registry(contents, source):
    registry = {}
    for line in contents.splitlines():
        columns = line.partition("#")[0].strip().split(None, 2)
        if len(columns) < 2:
            continue
        prefix = columns[0]
        digits, _, mask = prefix.partition("/")
        digits = digits.replace(":", "").replace("-", "").replace(".", "")
        try:
            bits = int(mask) if mask else 4 * len(digits)
            if not 0 < bits <= 4 * len(digits) <= 48:
                continue
            key = int(digits, 16) >> (4 * len(digits) - bits)
        except ValueError:
            continue
        registry.setdefault(bits, {})[key] = (columns[-1].strip(), prefix, source)
    return registry


def load_registry(executable, warnings, extra_path=None):
    result = subprocess.run(
        [executable, "-G", "manuf"], capture_output=True,
        encoding="utf-8", errors="replace",
    )
    registry = parse_registry(result.stdout, "TShark local manuf registry") if result.returncode == 0 else {}
    if not registry:
        warnings.append("TShark's local MAC manufacturer registry is unavailable.")
    if extra_path is not None:
        extra = parse_registry(extra_path.read_text(encoding="utf-8"), f"Local file: {extra_path.name}")
        if not extra:
            raise ValueError(f"No valid manufacturer prefixes in {extra_path}")
        for bits, entries in extra.items():
            registry.setdefault(bits, {}).update(entries)
    return registry


def vendor_estimates(endpoints, registry):
    widths = sorted(registry, reverse=True)
    for endpoint in endpoints:
        if endpoint["address_type"] != "mac":
            continue
        mac = int(endpoint["address"].replace(":", ""), 16)
        if (mac >> 40) & 0b11:  # Group or locally administered address.
            continue
        for bits in widths:
            match = registry[bits].get(mac >> (48 - bits))
            if match:
                vendor, prefix, source = match
                yield {
                    "endpoint_id": endpoint["endpoint_id"], "mac": endpoint["address"],
                    "vendor": vendor, "matched_prefix": prefix, "prefix_length_bits": bits,
                    "source": source,
                }
                break
