"""Fail if the package, Helm chart and (optionally) git tag disagree on the version.

    python scripts/check_version.py            # package vs chart
    python scripts/check_version.py v0.3.0     # ... and the release tag
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def versions() -> dict[str, str]:
    pkg = re.search(r'__version__\s*=\s*"([^"]+)"', (ROOT / "scopeguard/__init__.py").read_text()).group(1)
    chart = (ROOT / "deploy/helm/scopeguard/Chart.yaml").read_text()
    return {
        "scopeguard/__init__.py": pkg,
        "Chart.yaml version": re.search(r"^version:\s*(\S+)", chart, re.M).group(1),
        "Chart.yaml appVersion": re.search(r'^appVersion:\s*"?([^"\s]+)', chart, re.M).group(1),
        ".env.example": re.search(r"^SCOPEGUARD_VERSION=(\S+)",
                                  (ROOT / "deploy/compose/.env.example").read_text(), re.M).group(1),
    }


def main(argv: list[str]) -> int:
    v = versions()
    if len(argv) > 1:
        v["git tag"] = argv[1].removeprefix("refs/tags/").removeprefix("v")
    if len(set(v.values())) != 1:
        for k, val in v.items():
            print(f"  {k:24} {val}")
        print("version mismatch: bump them together (see docs/RELEASING.md)")
        return 1
    print(f"version {next(iter(v.values()))} consistent across {', '.join(v)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
