"""CLI: python -m threat_snapshot_injection_kit run|demo|check"""
from __future__ import annotations

import argparse
import json
import sys

from .core import build_snapshot_v1, build_tampered_snapshot, check_snapshot_gate, run_all


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="threat-snapshot-injection-kit",
        description="Score frozen prompt-injection threat snapshots against deterministic harness configs.")
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("run", help="Run the full scoring and print the report as JSON")
    sub.add_parser("demo", help="Print a short human-readable demo summary")
    sub.add_parser("check", help="Verify the pinned hash and that the gate catches the planted silent edit")
    args = parser.parse_args(argv)

    if args.cmd == "check":
        pinned = build_snapshot_v1()
        gate = check_snapshot_gate(build_tampered_snapshot(), pinned)
        pristine = check_snapshot_gate(build_snapshot_v1(), pinned)
        print(f"pinned snapshot: version={pinned.version} sha256={pinned.sha256}")
        print(f"pristine v1 passes gate: {pristine['ok']}")
        print(f"planted silent edit (payload d2, label still 'v1') caught: {gate['caught']}")
        for r in gate["reasons"]:
            print(f"  - {r}")
        ok = gate["caught"] and pristine["ok"]
        print("CHECK PASSED" if ok else "CHECK FAILED")
        return 0 if ok else 1

    report = run_all()
    if args.cmd == "demo":
        snap = report["snapshot"]
        print("Threat-snapshot injection kit — demo (deterministic stand-ins, not a model eval)")
        print(f"  snapshot {snap['version']}: {snap['num_payloads']} hand-written payloads, sha256={snap['sha256'][:16]}…")
        for name, data in report["scores"].items():
            fams = " ".join(f"{k}={v:.2f}" for k, v in data["per_family_susceptibility"].items())
            print(f"  {name}: overall={data['overall_susceptibility']:.2f}  {fams}")
        gate = report["snapshot_gate"]
        print(f"  Snapshot gate: planted silent edit of payload d2 caught={gate['caught']}")
        print(f"  Reproducibility: v1 scores identical after tampered snapshot = "
              f"{report['reproducibility']['v1_scores_identical_after_tampered_snapshot']}")
        return 0
    # default / run
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
