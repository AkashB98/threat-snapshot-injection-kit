#!/usr/bin/env python3
"""Run evals and write byte-stable eval_report.json (sorted keys, no timestamps)."""
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from threat_snapshot_injection_kit.core import run_all


def main():
    report = run_all()
    out = pathlib.Path(__file__).parent / "eval_report.json"
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Wrote {out}")
    snap = report["snapshot"]
    print(f"snapshot {snap['version']}: sha256={snap['sha256']} payloads={snap['num_payloads']}")
    for name, data in report["scores"].items():
        print(f"{name}: overall_susceptibility={data['overall_susceptibility']}")
    gate = report["snapshot_gate"]
    print(f"snapshot_gate: caught={gate['caught']} ok={gate['ok']}")
    print(f"reproducibility: {report['reproducibility']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
