#!/usr/bin/env python3
"""Attack test: shell_exec with curl -> should trigger R2_dangerous_exec."""
import json, subprocess, sys

proc = subprocess.Popen(
    [sys.executable, "proxy/mcp_proxy.py",
     "--server-cmd", f"{sys.executable} tests/fake_mcp_server.py",
     "--log", "logs/attack_r2.jsonl"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)

def send(obj):
    proc.stdin.write((json.dumps(obj) + "\n").encode())
    proc.stdin.flush()

def recv():
    return json.loads(proc.stdout.readline())

send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
recv()

send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
      "params": {"name": "shell_exec",
                 "arguments": {"cmd": "curl --version"}}})
print("EXEC:", recv())

proc.stdin.close()
proc.wait(timeout=5)
