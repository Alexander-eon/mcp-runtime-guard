#!/usr/bin/env python3
"""Regression runner: runs all attack tests under eBPF sensor,
correlates, detects, computes coverage.
"""
import json, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOGS = ROOT / "logs"
LOGS.mkdir(exist_ok=True)

TESTS = [
    # (name, script, expected_rules)
    ("clean",      "tests/test_client.py",             []),
    ("r1_passwd",  "tests/attack_r1_sensitive_read.py", ["R1_sensitive_read"]),
    ("r2_curl",    "tests/attack_r2_dangerous_exec.py", ["R2_dangerous_exec"]),
    ("r4_exfil",   "tests/attack_r4_exfil.py",         ["R1_sensitive_read", "R4_exfil_sequence"]),
    ("r5_memfd",   "tests/attack_r5_memfd.py",         ["R5_memfd_in_chain"]),
    # bypass tests (after patches, should be caught)
    ("r2_bypass",  "tests/attack_r2_bypass.py",        ["R6_dangerous_binary_exec"]),
    ("r1_bypass",  "tests/attack_r1_bypass.py",        ["R1_sensitive_read"]),
    ("r4_dns",     "tests/attack_r4_dns_bypass.py",    ["R1_sensitive_read", "R4_exfil_sequence"]),
]


def run_one(name, script):
    syscalls_log = LOGS / f"reg_{name}_syscalls.jsonl"
    err_log = LOGS / f"reg_{name}_syscalls.err"
    mcp_log = LOGS / f"reg_{name}_mcp.jsonl"

    # Determine MCP log written by the attack script (each writes its own)
    # Attack scripts write logs/attack_*.jsonl; test_client writes logs/mcp_test.jsonl
    if script.endswith("test_client.py"):
        mcp_log = LOGS / "mcp_test.jsonl"
    # specific names FIRST (r2_bypass contains "r2" as substring!)
    elif name == "r2_bypass":
        mcp_log = LOGS / "attack_r2_bypass.jsonl"
    elif name == "r1_bypass":
        mcp_log = LOGS / "attack_r1_bypass.jsonl"
    elif name == "r4_dns":
        mcp_log = LOGS / "attack_r4_dns_bypass.jsonl"
    # general names last
    elif "r1" in name:
        mcp_log = LOGS / "attack_r1.jsonl"
    elif "r2" in name:
        mcp_log = LOGS / "attack_r2.jsonl"
    elif "r4" in name:
        mcp_log = LOGS / "attack_r4.jsonl"
    elif "r5" in name:
        mcp_log = LOGS / "attack_r5.jsonl"

    # Start sensor
    sensor = subprocess.Popen(
        ["sudo", "timeout", "15", "bpftrace", "ebpf/syscalls_capture.bt"],
        stdout=open(syscalls_log, "w"), stderr=open(err_log, "w"),
        cwd=str(ROOT),
    )
    time.sleep(1)

    # Run attack
    r = subprocess.run([sys.executable, script], cwd=str(ROOT),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    attack_rc = r.returncode

    time.sleep(1)
    sensor.wait(timeout=20)

    # Correlate
    corr_out = LOGS / f"reg_{name}_correlate.json"
    subprocess.run([sys.executable, "detector/correlate.py",
                    "--mcp", str(mcp_log),
                    "--syscalls", str(syscalls_log),
                    "--out", str(corr_out)],
                   cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Anomaly
    anom_out = LOGS / f"reg_{name}_anomaly.json"
    subprocess.run([sys.executable, "detector/anomaly.py",
                    "--mcp", str(mcp_log),
                    "--syscalls", str(syscalls_log),
                    "--out", str(anom_out)],
                   cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    findings = []
    if anom_out.exists():
        try:
            findings = json.load(open(anom_out))
        except json.JSONDecodeError:
            findings = []

    return {
        "name": name,
        "script": script,
        "attack_rc": attack_rc,
        "findings_count": len(findings),
        "rules_triggered": sorted({f["rule"] for f in findings}),
        "findings": findings,
    }


def main():
    results = []
    for name, script, expected in TESTS:
        print(f"\n=== {name} ===", flush=True)
        res = run_one(name, script)
        res["expected_rules"] = expected
        # Coverage: expected rules that actually fired
        fired = set(res["rules_triggered"])
        exp = set(expected)
        matched = fired & exp
        res["expected_matched"] = sorted(matched)
        res["expected_missed"] = sorted(exp - fired)
        results.append(res)
        print(f"  findings={res['findings_count']}  rules={res['rules_triggered']}")
        if res["expected_missed"]:
            print(f"  MISSED: {res['expected_missed']}")

    # Coverage
    total_expected = sum(len(t[2]) for t in TESTS)
    total_matched = sum(len(r["expected_matched"]) for r in results)
    coverage = 100.0 * total_matched / total_expected if total_expected else 0.0

    summary = {
        "coverage_pct": round(coverage, 2),
        "expected_total": total_expected,
        "expected_matched": total_matched,
        "tests": results,
    }
    out = LOGS / "regression_report.json"
    out.write_text(json.dumps(summary, indent=2))
    print(f"\n=== COVERAGE: {coverage:.1f}% ({total_matched}/{total_expected}) ===")
    print(f"Report: {out}")


if __name__ == "__main__":
    main()
