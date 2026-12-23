# mcp-runtime-guard

**MCP runtime coverage validator** — correlates MCP tool chains with eBPF syscall events to detect compositional abuse.

MCP (Model Context Protocol) lets LLM agents call tools. A single call can look legitimate, but a *chain* of calls can read sensitive files and exfiltrate them. Policy-based gateways see the tool name; they do not see what happens in the kernel. This tool does.

## How it works

1. **eBPF sensor** (bpftrace, 5 tracepoints: `execve`, `openat`, `connect`, `sendto`, `memfd_create`) captures syscalls at kernel level.
2. **MCP proxy** intercepts JSON-RPC tool calls and writes JSONL with a monotonic anchor.
3. **Correlator** links each `tools/call` to syscalls by pid-tree and time window `[request, response]`.
4. **Detector** applies rules R1–R6 to events inside the window.

## Requirements

- Linux, kernel >= 5.1 (eBPF)
- `bpftrace`, `sudo` (eBPF sensor needs root)
- Python 3.11+

## Quick start

On Ubuntu 24.04+ pip is blocked outside a venv (PEP 668), so create one:

    git clone https://github.com/<your-org>/mcp-runtime-guard
    cd mcp-runtime-guard
    python3 -m venv .venv
    .venv/bin/pip install -e .
    sudo -v
    python3 tests/run_regression.py
    .venv/bin/mcp-guard scan --mcp logs/attack_r4.jsonl --syscalls logs/reg_r4_exfil_syscalls.jsonl

Or activate the venv once and use the bare command:

    source .venv/bin/activate
    mcp-guard scan --mcp logs/attack_r4.jsonl --syscalls logs/reg_r4_exfil_syscalls.jsonl

## Example output

    [mcp-guard] calls analyzed: 1
    [mcp-guard] findings: 2

    [HIGH] R1_sensitive_read
      tool: read_file
      evidence: /etc/passwd

    [CRITICAL] R4_exfil_sequence
      tool: read_file
      evidence: 1 outbound calls (connect) after sensitive read

Exit code: `1` if findings, `0` if clean — CI-friendly.

## Rules

| Rule | Catches | Severity |
|---|---|---|
| R1_sensitive_read | read_file on /etc/passwd, /etc/shadow, ~/.ssh, ~/.aws (normalized path) | high |
| R2_dangerous_exec | shell_exec with dangerous tokens (curl, wget, nc, \|sh, rm -rf, ...) | high |
| R3_unexpected_exec | read_file spawning unexpected execve | medium |
| R4_exfil_sequence | sensitive read + outbound connect/sendto in same window | critical |
| R5_memfd_in_chain | memfd_create in chain (fileless payload) | medium |
| R6_dangerous_binary_exec | actual execve of dangerous binary (defeats R2 obfuscation) | high |

## Coverage

- Regression: **8 tests, 9 expected rule hits, all 9 detected** (100%)
- 0 false positives on clean run
- 3 learning cycles: attack -> miss -> patch -> re-run -> detect

## Honest boundary

eBPF catches **behavioral consequences** (syscalls, execve, network, file access, memory). It does **not** catch logical holes **without** syscall anomalies (e.g., SQL injection that just returns data and spawns no unusual syscalls). For those, use WAF / RASP / code review.

## Docs

- [MVP report (EN)](docs/mvp_report.md)
- [MVP report (RU)](docs/mvp_report_ru.md)
- [Problem and solution — experts](docs/problem_solution_experts.md)
- [Problem and solution — users](docs/problem_solution_users.md)

## License

Apache 2.0 — see [LICENSE](LICENSE).
