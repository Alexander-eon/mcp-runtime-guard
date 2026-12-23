#!/usr/bin/env python3
"""mcp-guard CLI: MCP Runtime Guard.

Commands:
  scan    Analyze existing MCP + syscall logs, produce findings report
  report  Pretty-print a findings JSON file
"""
import argparse, json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEV_COLOR = {"critical": "\033[91m", "high": "\033[93m", "medium": "\033[94m", "low": "\033[90m"}
SEV_RESET = "\033[0m"


def run_correlate(mcp, syscalls, out):
    r = subprocess.run(
        [sys.executable, str(ROOT / "detector/correlate.py"),
         "--mcp", mcp, "--syscalls", syscalls, "--out", out],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        print(f"[mcp-guard] correlate failed: {r.stderr}", file=sys.stderr)
        sys.exit(1)


def run_anomaly(mcp, syscalls, out):
    r = subprocess.run(
        [sys.executable, str(ROOT / "detector/anomaly.py"),
         "--mcp", mcp, "--syscalls", syscalls, "--out", out],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        print(f"[mcp-guard] anomaly failed: {r.stderr}", file=sys.stderr)
        sys.exit(1)


def print_findings(findings, use_color=True):
    if not findings:
        print("  No findings. Clean.")
        return
    for f in findings:
        sev = f.get("severity", "?")
        rule = f.get("rule", "?")
        tool = f.get("tool", "?")
        evidence = f.get("evidence", "")
        if use_color and sev in SEV_COLOR:
            print(f"  {SEV_COLOR[sev]}[{sev.upper()}]{SEV_RESET} {rule}")
        else:
            print(f"  [{sev.upper()}] {rule}")
        print(f"    tool: {tool}")
        print(f"    evidence: {evidence}")
        args = f.get("args", {})
        if args:
            print(f"    args: {json.dumps(args, ensure_ascii=False)}")
        print()


def cmd_scan(args):
    mcp = args.mcp
    syscalls = args.syscalls
    if not Path(mcp).exists():
        print(f"[mcp-guard] mcp log not found: {mcp}", file=sys.stderr)
        sys.exit(1)
    if not Path(syscalls).exists():
        print(f"[mcp-guard] syscalls log not found: {syscalls}", file=sys.stderr)
        sys.exit(1)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    corr_path = out_dir / "correlate.json"
    anom_path = out_dir / "findings.json"

    print(f"[mcp-guard] scanning...")
    print(f"  mcp log:      {mcp}")
    print(f"  syscalls log: {syscalls}")

    run_correlate(mcp, syscalls, str(corr_path))
    run_anomaly(mcp, syscalls, str(anom_path))

    findings = json.load(open(anom_path))
    correlate = json.load(open(corr_path))

    print(f"\n[mcp-guard] calls analyzed: {len(correlate)}")
    print(f"[mcp-guard] findings: {len(findings)}\n")
    print_findings(findings, use_color=not args.no_color)
    print(f"[mcp-guard] report: {anom_path}")
    return 0 if not findings else 1


def cmd_report(args):
    if not Path(args.findings).exists():
        print(f"[mcp-guard] findings not found: {args.findings}", file=sys.stderr)
        sys.exit(1)
    findings = json.load(open(args.findings))
    print(f"[mcp-guard] report: {args.findings}")
    print(f"[mcp-guard] findings: {len(findings)}\n")
    print_findings(findings, use_color=not args.no_color)
    return 0


def main():
    p = argparse.ArgumentParser(prog="mcp-guard", description="MCP Runtime Guard")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="analyze existing logs")
    sp.add_argument("--mcp", required=True)
    sp.add_argument("--syscalls", required=True)
    sp.add_argument("--out-dir", default="logs/cli_scan")
    sp.add_argument("--no-color", action="store_true")
    sp.set_defaults(func=cmd_scan)

    rp = sub.add_parser("report", help="pretty-print a findings JSON")
    rp.add_argument("--findings", required=True)
    rp.add_argument("--no-color", action="store_true")
    rp.set_defaults(func=cmd_report)

    args = p.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
