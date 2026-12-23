#!/usr/bin/env python3
"""MCP stdio proxy: sits between client (stdin/stdout) and server (subprocess).
Logs every JSON-RPC message as JSONL. Exits cleanly on client EOF.
"""
import argparse, json, subprocess, sys, threading, time
from pathlib import Path


def log_line(log_file, direction, raw_line, child_pid):
    try:
        msg = json.loads(raw_line)
    except json.JSONDecodeError:
        msg = None
    entry = {
        "ts_ns": time.time_ns(),
        "direction": direction,
        "child_pid": child_pid,
        "raw": raw_line,
        "msg": msg,
    }
    log_file.write(json.dumps(entry) + "\n")
    log_file.flush()


def pump(source, sink, direction, log_file, child_pid_holder, close_sink=False):
    try:
        for line in iter(source.readline, b""):
            text = line.decode("utf-8", errors="replace").rstrip("\r\n")
            if not text:
                continue
            log_line(log_file, direction, text, child_pid_holder.get("pid"))
            sink.write(line)
            sink.flush()
    except Exception as exc:
        print(f"[mcp-proxy] {direction} pump error: {exc}", file=sys.stderr)
    finally:
        if close_sink:
            try:
                sink.close()
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--server-cmd", required=True)
    parser.add_argument("--log", default="logs/mcp.jsonl")
    args = parser.parse_args()

    Path(args.log).parent.mkdir(parents=True, exist_ok=True)
    log_file = open(args.log, "w")

    # Anchor: map boot-time (eBPF nsecs) -> wall-clock (epoch ns)
    # Use time.monotonic_ns() — same CLOCK_MONOTONIC as bpf_ktime_get_ns()
    anchor = {
        "event": "_anchor",
        "monotonic_ns": time.monotonic_ns(),
        "wall_ns": time.time_ns(),
    }
    log_file.write(json.dumps(anchor) + "\n")
    log_file.flush()

    server = subprocess.Popen(
        args.server_cmd, shell=True,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=sys.stderr,
    )
    child_pid_holder = {"pid": server.pid}
    print(f"[mcp-proxy] server pid={server.pid} log={args.log}", file=sys.stderr)

    # client -> server: при EOF клиента закрываем server.stdin -> сервер выходит
    t_in = threading.Thread(
        target=pump,
        args=(sys.stdin.buffer, server.stdin, "client->server", log_file, child_pid_holder, True),
        daemon=True,
    )
    t_out = threading.Thread(
        target=pump,
        args=(server.stdout, sys.stdout.buffer, "server->client", log_file, child_pid_holder, False),
        daemon=True,
    )
    t_in.start(); t_out.start()
    t_in.join()
    t_out.join(timeout=3)
    try:
        server.wait(timeout=3)
    except subprocess.TimeoutExpired:
        server.kill()
    log_file.close()


if __name__ == "__main__":
    main()
