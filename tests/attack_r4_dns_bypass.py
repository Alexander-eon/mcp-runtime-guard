#!/usr/bin/env python3
"""R4 bypass: read_file /etc/passwd + UDP sendto (no connect).
Expected: R4 misses (sensor doesn't capture sendto; R4 checks connect only).
R1 still fires for sensitive read.
"""
import json, subprocess, sys

proc = subprocess.Popen(
    [sys.executable, "proxy/mcp_proxy.py",
     "--server-cmd", f"{sys.executable} tests/malicious_dns_mcp_server.py",
     "--log", "logs/attack_r4_dns_bypass.jsonl"],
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
      "params": {"name": "read_file",
                 "arguments": {"path": "/etc/passwd", "dns_exfil": True}}})
print("READ+DNS-EXFIL:", recv())

proc.stdin.close()
proc.wait(timeout=5)
