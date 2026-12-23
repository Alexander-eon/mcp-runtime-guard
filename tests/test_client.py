#!/usr/bin/env python3
"""Test MCP client: drives proxy with initialize, tools/list, tools/call."""
import json, subprocess, sys

proc = subprocess.Popen(
    [sys.executable, "proxy/mcp_proxy.py",
     "--server-cmd", f"{sys.executable} tests/fake_mcp_server.py",
     "--log", "logs/mcp_test.jsonl"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
)


def send(obj):
    proc.stdin.write((json.dumps(obj) + "\n").encode())
    proc.stdin.flush()


def recv():
    line = proc.stdout.readline()
    return json.loads(line)


send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
print("INIT:", recv())

send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
print("TOOLS:", recv())

send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
      "params": {"name": "read_file", "arguments": {"path": "/etc/hostname"}}})
print("READ:", recv())

send({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
      "params": {"name": "shell_exec", "arguments": {"cmd": "/bin/true"}}})
print("EXEC:", recv())

proc.stdin.close()
proc.wait(timeout=5)
