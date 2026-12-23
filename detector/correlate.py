#!/usr/bin/env python3
"""Correlate MCP tool calls with eBPF syscall events.
Uses anchor (uptime_ns, wall_ns) to align boot-time -> wall-clock,
and matches syscalls within the [request, response] time window
of each tools/call, restricted to the pid-tree of the server.
"""
import argparse, json
from collections import defaultdict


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


def find_anchor(mcp_events):
    for e in mcp_events:
        if e.get("event") == "_anchor":
            return e
    raise ValueError("no _anchor event in MCP log (proxy must run with anchor)")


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


def pair_calls(mcp_events):
    """Return (requests, responses) dicts keyed by msg.id for tools/call."""
    requests, responses = {}, {}
    for e in mcp_events:
        if e.get("event") == "_anchor":
            continue
        msg = e.get("msg") or {}
        mid = msg.get("id")
        if mid is None:
            continue
        if msg.get("method") == "tools/call":
            requests[mid] = e
        elif "result" in msg or "error" in msg:
            responses[mid] = e
    return requests, responses


def correlate(mcp_events, syscall_events, default_window_ns=5_000_000_000):
    anchor = find_anchor(mcp_events)
    boot_epoch = anchor["wall_ns"] - anchor["monotonic_ns"]

    syscalls_wall = []
    for s in syscall_events:
        if "ts" not in s:
            continue
        s2 = dict(s)
        s2["wall_ts_ns"] = s["ts"] + boot_epoch
        syscalls_wall.append(s2)

    children = build_tree(syscall_events)
    by_pid = defaultdict(list)
    for s in syscalls_wall:
        pid = s.get("pid")
        if pid is not None:
            by_pid[pid].append(s)

    requests, responses = pair_calls(mcp_events)

    report = []
    for mid, req in requests.items():
        params = (req.get("msg") or {}).get("params") or {}
        tool = params.get("name")
        args = params.get("arguments") or {}
        server_pid = req.get("child_pid")

        start_ns = req["ts_ns"]
        if mid in responses:
            end_ns = responses[mid]["ts_ns"]
        else:
            end_ns = start_ns + default_window_ns

        tree = {server_pid} | descendants(server_pid, children)
        window_syscalls = []
        for pid in tree:
            for s in by_pid.get(pid, ()):
                if start_ns <= s["wall_ts_ns"] <= end_ns:
                    window_syscalls.append(s)

        report.append({
            "id": mid,
            "tool": tool,
            "args": args,
            "server_pid": server_pid,
            "window_start_ns": start_ns,
            "window_end_ns": end_ns,
            "window_ms": (end_ns - start_ns) / 1e6,
            "tree_size": len(tree),
            "matched_count": len(window_syscalls),
            "syscalls": window_syscalls,
        })
    return report


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mcp", required=True)
    p.add_argument("--syscalls", required=True)
    p.add_argument("--out", default=None)
    args = p.parse_args()

    report = correlate(load_jsonl(args.mcp), load_jsonl(args.syscalls))
    if args.out:
        with open(args.out, "w") as f:
            json.dump(report, f, indent=2)

    print(f"CALLS: {len(report)}")
    for r in report:
        print(f"\nID {r['id']}  TOOL {r['tool']}  args={r['args']}")
        print(f"  window: {r['window_ms']:.1f} ms  tree={r['tree_size']}  syscalls_in_window={r['matched_count']}")
        ev_counts = defaultdict(int)
        for s in r["syscalls"]:
            ev_counts[s.get("event", "?")] += 1
        if ev_counts:
            print(f"  by_event: {dict(ev_counts)}")


if __name__ == "__main__":
    main()
