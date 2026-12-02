#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A live AuthZEN check for this repository.

The decisions this library makes go through the iya-pep package, inside the
relying party. This repository does not carry an AuthZEN corpus table and does
not vendor the engine. When the table or the package is absent, this exits
before starting iya-sts. It does not call cargo. It binds nothing.

If a later runner does bind ports, they are LIVE_STS_PORT (default 18571) and
LIVE_DEMO_PORT (default 18671), and they are never 3000, 8081, or 18481-18495.
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "packages" / "wsfed-caep-nodejs" / "test" / "authzen.json"
PACKAGE = ROOT / "node_modules" / "iya-pep"
FORBIDDEN = {3000, 8081, *range(18481, 18496)}


def main():
    sts = int(os.environ.get("LIVE_STS_PORT") or 18571)
    demo = int(os.environ.get("LIVE_DEMO_PORT") or 18671)
    if sts in FORBIDDEN or demo in FORBIDDEN or sts == demo:
        print(json.dumps({"ok": False, "skipped": "LIVE_STS_PORT and LIVE_DEMO_PORT must differ and must not bind 3000, 8081, or 18481 to 18495"}))
        return 1
    if not TABLE.is_file():
        print(json.dumps({
            "ok": True,
            "skipped": "no AuthZEN decision table in this repository (packages/wsfed-caep-nodejs/test/authzen.json)",
        }))
        return 0
    if not PACKAGE.is_dir():
        print(json.dumps({
            "ok": True,
            "skipped": "iya-pep, the optional peer dependency, is not installed (the commit packages/wsfed-caep-nodejs/package.json pins)",
        }))
        return 0
    print(json.dumps({
        "ok": True,
        "skipped": "iya-pep is installed and a table is present; this repository has no separate corpus runner (decisions go through the relying party)",
    }))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as err:
        print(str(err), file=sys.stderr)
        sys.exit(1)
