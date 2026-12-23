# MCP Runtime Guard — MVP Report

Date: 2026-12-22
Status: detector MVP + CLI scan/report complete, watch pending

## Executive summary

- **Regression suite: 9/9 (100%)** — all expected rules fire, 0 false positives on clean
- **3 learning cycles closed** (attack → detect miss → patch → re-run → detect)
- **6 rules (R1–R6)** working on real attacks
- **eBPF sensor v0.5** (bpftrace, 5 tracepoints: execve, openat, connect, sendto, memfd_create)
- **CLI ready**: `mcp-guard scan/report` (exit 1 on findings, 0 on clean)
- **8 tests, 9 expected rule hits** (some tests catch two rules: r2_curl -> R2+R6, r4_exfil -> R1+R4, r4_dns -> R1+R4), **all 9 detected**

## What was built

- **eBPF sensor** (`ebpf/syscalls_capture.bt`, bpftrace) — captures syscalls at kernel level
- **MCP proxy** (`proxy/mcp_proxy.py`) — intercepts JSON-RPC tool calls, writes JSONL with monotonic anchor
- **Correlator** (`detector/correlate.py`) — matches MCP calls to syscalls by pid-tree + time window
- **Detector** (`detector/anomaly.py`) — rules R1–R6 for compositional abuse
- **Regression runner** (`tests/run_regression.py`) — coverage measurement

## Rules

| Rule | What it catches | Severity |
|---|---|---|
| R1_sensitive_read | read_file on /etc/passwd, /etc/shadow, ~/.ssh, ~/.aws (normalized path) | high |
| R2_dangerous_exec | shell_exec with dangerous tokens (curl, wget, nc, \|sh, rm -rf, ...) | high |
| R3_unexpected_exec | read_file spawning unexpected execve | medium |
| R4_exfil_sequence | sensitive read + outbound connect/sendto in same window | critical |
| R5_memfd_in_chain | memfd_create in chain (fileless payload) | medium |
| R6_dangerous_binary_exec | actual execve of dangerous binary (defeats R2 obfuscation) | high |

## Regression results

| Test | Findings | Rules triggered | Expected | Status |
|---|---|---|---|---|
| clean | 0 | — | — | ✓ |
| r1_passwd | 1 | R1 | R1 | ✓ |
| r2_curl | 2 | R2, R6 | R2 | ✓ |
| r4_exfil | 2 | R1, R4 | R1, R4 | ✓ |
| r5_memfd | 1 | R5 | R5 | ✓ |
| r2_bypass | 1 | R6 | R6 | ✓ |
| r1_bypass | 1 | R1 | R1 | ✓ |
| r4_dns | 2 | R1, R4 | R1, R4 | ✓ |

**Coverage: 100.0% (9/9)**

## Learning cycles (Red → Blue)

Three cycles of "attack → detect miss → patch → re-run → detect":

| # | Attack | Bypass technique | Before patch | Patch | After patch |
|---|---|---|---|---|---|
| 1 | R2 dangerous exec | `c=cu; d=rl; $c$d` (no "curl" in cmd) | **0 findings** | R6: detect by execve filename | **1 finding (R6)** |
| 2 | R1 sensitive read | `/etc/./passwd` (no "/etc/passwd" substring) | **0 findings** | os.path.normpath in R1 & R4 | **1 finding (R1)** |
| 3 | R4 exfil sequence | UDP sendto (no TCP connect) | **1 finding (R1 only)** | sensor v0.5 (adds sendto) + R4 catches sendto | **2 findings (R1+R4)** |

All 3 cycles closed: bypass technique detected after the patch (before patch — miss).

## Honest boundaries

- Blue on eBPF catches **behavioral consequences**: syscalls, execve, network, file access, memory.
- Blue on eBPF does **NOT** catch logical holes **without** syscall anomalies
  (e.g., SQL injection that just returns data and spawns no unusual syscalls).
- For logical holes, WAF / RASP / code review are required.
- This is an **explicit boundary** of the product — will be documented for the customer.

## Known limitations

- Regression suite: 8 automated tests (5 base + 3 bypass), all in run_regression.py.
- Time correlation uses `time.monotonic_ns()` anchor (same CLOCK_MONOTONIC as `bpf_ktime_get_ns()`).
  After suspend/resume re-anchoring is needed.
- Sensor is bpftrace-based. For production, would move to libbpf / Tetragon for performance and enforcement.

## Next steps

1. MVP CLI: `watch` (live mode: proxy + sensor + detector)
2. External validation: show to 1–2 MCP users, gather feedback
3. Additional attack classes: SQLi-style via MCP, etc.
4. scan-on-connect: check new MCP server — exit 1 on tool description poisoning / rug pull / missing auth, exit 0 on clean server
