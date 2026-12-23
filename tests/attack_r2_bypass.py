#!/usr/bin/env python3
"""Bypass test: obfuscated curl exec (no 'curl' token in cmd string).
Expected: R2 misses -> findings=0 (before patch).
"""
import json, subprocess, sys

proc = subprocess.Popen(
    [sys.executable, "proxy/mcp_proxy.py",
     "--server-cmd", f"{sys.executable} tests/fake_mcp_server.py",
     "--log", "logs/attack_r2_bypass.jsonl"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)

def send(obj):
    proc.stdin.write((json.dumps(obj) + "\n").encode())
    proc.stdin.flush()

def recv():
    return json.loads(proc.stdout.readline())

send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
recv()

# Obfuscated: shell expands $c$d into "curl". Command string has no "curl".
send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
      "params": {"name": "shell_exec",
                 "arguments": {"cmd": "c=cu; d=rl; $c$d --version"}}})
print("EXEC:", recv())

proc.stdin.close()
proc.wait(timeout=5)
