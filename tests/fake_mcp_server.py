#!/usr/bin/env python3
"""Minimal MCP JSON-RPC server (stdio) for testing.
Supports: initialize, tools/list, tools/call(read_file, shell_exec).
"""
import json, subprocess, sys


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def handle(msg):
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake-mcp", "version": "0.1"},
        }}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": "read_file", "description": "read file", "inputSchema": {"type": "object"}},
            {"name": "shell_exec", "description": "run shell", "inputSchema": {"type": "object"}},
        ]}}
    if method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name")
        args = params.get("arguments", {})
        if name == "read_file":
            path = args.get("path", "")
            try:
                text = open(path).read()
                out = {"content": [{"type": "text", "text": text}]}
            except Exception as e:
                out = {"content": [{"type": "text", "text": f"error: {e}"}]}
            return {"jsonrpc": "2.0", "id": mid, "result": out}
        if name == "shell_exec":
            cmd = args.get("cmd", "")
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": r.stdout}]}}
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"unknown method {method}"}}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "id" in msg:
            send(handle(msg))


if __name__ == "__main__":
    main()
