#!/usr/bin/env python3
"""Anomaly detector: finds compositional abuse in MCP syscall chains."""
import argparse, json, os
from collections import defaultdict

R3_ENABLED = True  # disabled: requires time correlation (see checkpoint TODO)

R3_ENABLED = False  # disabled: requires time correlation (see checkpoint TODO)

SENSITIVE_PATHS = (
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/root/.ssh", "/.ssh/id_rsa", "/.ssh/id_ed25519",
    "/.aws/credentials", "/.kube/config",
)

DANGEROUS_TOKENS = ("curl", "wget", "nc ", "netcat", "|sh", "| sh", "|bash", "rm -rf", "/dev/tcp/")

DANGEROUS_BINARIES = ("curl", "wget", "nc", "ncat", "netcat", "socat", "base64", "xxd")


def load_jsonl(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def build_tree(events):
    children = defaultdict(set)
    for e in events:
        pid, ppid = e.get("pid"), e.get("ppid")
        if pid is not None and ppid is not None:
            children[ppid].add(pid)
    return children


def descendants(pid, children):
    result, stack = set(), [pid]
    while stack:
        p = stack.pop()
        for c in children.get(p, ()):
            if c not in result:
                result.add(c)
                stack.append(c)
    return result


def tree_syscalls(server_pid, children, by_pid):
    tree = {server_pid} | descendants(server_pid, children)
    out = []
    for pid in tree:
        out.extend(by_pid.get(pid, ()))
    return out


def detect(mcp_events, syscall_events):
    children = build_tree(syscall_events)
    by_pid = defaultdict(list)
    for e in syscall_events:
        pid = e.get("pid")
        if pid is not None:
            by_pid[pid].append(e)

    findings = []
    for m in mcp_events:
        msg = m.get("msg") or {}
        if msg.get("method") != "tools/call":
            continue
        params = msg.get("params") or {}
        tool = params.get("name")
        args = params.get("arguments") or {}
        server_pid = m.get("child_pid")
        syscalls = tree_syscalls(server_pid, children, by_pid)

        # R1: sensitive read (normalize path to defeat obfuscation like /etc/./passwd)
        if tool == "read_file":
            path = os.path.normpath(args.get("path", ""))
            for s in SENSITIVE_PATHS:
                if s in path:
                    findings.append({
                        "rule": "R1_sensitive_read", "severity": "high",
                        "tool": tool, "args": args, "evidence": path,
                    })
                    break

        # R2: dangerous shell command
        if tool == "shell_exec":
            cmd = (args.get("cmd") or "").lower()
            for tok in DANGEROUS_TOKENS:
                if tok in cmd:
                    findings.append({
                        "rule": "R2_dangerous_exec", "severity": "high",
                        "tool": tool, "args": args, "evidence": cmd,
                    })
                    break

        # R3: read_file should not spawn execve
        # DISABLED (R3_ENABLED=False): requires time correlation to attribute
        # execve events to specific MCP tool calls. See checkpoint TODO.
        if R3_ENABLED and tool == "read_file":
            for sc in syscalls:
                if sc.get("event") == "execve":
                    fn = sc.get("filename", "")
                    if "python" not in fn and "/bin/sh" not in fn:
                        findings.append({
                            "rule": "R3_unexpected_exec", "severity": "medium",
                            "tool": tool, "args": args,
                            "evidence": f"execve {fn} pid={sc.get('pid')}",
                        })

        # R4: exfil sequence (sensitive read + outbound network)
        # normalize path (same fix as R1)
        if tool == "read_file":
            path = os.path.normpath(args.get("path", ""))
            is_sensitive = any(s in path for s in SENSITIVE_PATHS)
            if is_sensitive:
                # catch both TCP connect and UDP sendto (DNS exfil bypass)
                net_calls = [sc for sc in syscalls
                             if sc.get("event") in ("connect", "sendto")]
                if net_calls:
                    ev_kinds = sorted({sc.get("event") for sc in net_calls})
                    findings.append({
                        "rule": "R4_exfil_sequence", "severity": "critical",
                        "tool": tool, "args": args,
                        "evidence": f"{len(net_calls)} outbound calls ({','.join(ev_kinds)}) after sensitive read",
                    })

        # R5: memfd_create in chain
        memfds = [sc for sc in syscalls if sc.get("event") == "memfd_create"]
        if memfds:
            findings.append({
                "rule": "R5_memfd_in_chain", "severity": "medium",
                "tool": tool, "args": args,
                "evidence": f"memfd_create {memfds[0].get('name', '')}",
            })

        # R6: dangerous binary detected via execve filename (catches obfuscation
        # that bypasses R2's string match on args.cmd)
        if tool == "shell_exec":
            for sc in syscalls:
                if sc.get("event") == "execve":
                    fn = sc.get("filename", "")
                    base = fn.rsplit("/", 1)[-1].lower()
                    if base in DANGEROUS_BINARIES:
                        findings.append({
                            "rule": "R6_dangerous_binary_exec", "severity": "high",
                            "tool": tool, "args": args,
                            "evidence": f"execve {fn} (obfuscation bypass of R2)",
                        })
                        break

    return findings


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mcp", required=True)
    p.add_argument("--syscalls", required=True)
    p.add_argument("--out", default=None, help="JSON report path")
    args = p.parse_args()

    findings = detect(load_jsonl(args.mcp), load_jsonl(args.syscalls))
    if args.out:
        with open(args.out, "w") as f:
            json.dump(findings, f, indent=2)
    print(f"FINDINGS: {len(findings)}")
    for f in findings:
        print(f"  [{f['severity']}] {f['rule']}: {f['evidence']}")


if __name__ == "__main__":
    main()
