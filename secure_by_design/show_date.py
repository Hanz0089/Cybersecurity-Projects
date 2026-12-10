#!/usr/bin/env python3
"""Print the current date/time using subprocess with an argument array.

No credentials are needed for this task. If a future version
genuinely requires a secret, read it from an environment variable,
e.g. os.environ["ADMIN_PASSWORD"], never hardcode it.
"""

import subprocess
import sys


def main() -> int:
    result = subprocess.run(
        ["date"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return result.returncode
    print(result.stdout.strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
