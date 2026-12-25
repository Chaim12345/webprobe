#!/usr/bin/env python3
"""Resident memory of `webprobe-headless proxy` before and after N small
exchanges against an origin on loopback that this script starts (#1696).

Usage: python3 scripts/measure-proxy-memory.py BINARY [N] [--desktop] [-- PROXY OPTIONS]

Prints one JSON object: the memory of the process (from /proc, in kB) when
the proxy is up and idle, after the exchanges, and the difference per
exchange in bytes. Options after `--` go to the proxy, for example
`--logger-export FILE.csv`, with which the Logger follows the traffic as it
does in the desktop app. With `--desktop`, BINARY is the desktop app, which
needs a display: `xvfb-run -s "-screen 0 1440x900x24" python3 ...`.
Linux only; Python stdlib only; no host but 127.0.0.1 is contacted.
"""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

CONNECTIONS = 16
BODY = "<p>hello world, plain text</p>" * 30


async def origin_client(reader, writer):
    """One connection of the origin: a 1 KB HTML page for every GET."""
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            path = head.split(b" ", 2)[1].decode("latin-1")
            item = path.rsplit("/", 1)[-1].split("?")[0]
            body = f"<html><head><title>Item {item}</title></head><body>{BODY}</body></html>"
            writer.write(
                (
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\nServer: nginx\r\n"
                    f"Set-Cookie: seen={item}; Path=/\r\n\r\n{body}"
                ).encode()
            )
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def send(proxy_port, origin_port, numbers, sizes):
    """Exchanges over one kept-alive connection to the proxy."""
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    for i in numbers:
        request = (
            f"GET http://127.0.0.1:{origin_port}/catalog/item/{i}?ref=list&page={i % 50} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{origin_port}\r\n"
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36\r\n"
            "Accept: text/html,application/xhtml+xml\r\nAccept-Language: en-GB,en;q=0.9\r\n"
            "Cookie: sid=0123456789abcdef; theme=light\r\nConnection: keep-alive\r\n\r\n"
        ).encode()
        writer.write(request)
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        if not head.startswith(b"HTTP/1.1 200"):
            raise SystemExit(f"exchange {i}: {head[:80]!r}")
        length = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        await reader.readexactly(length)
        sizes.append(len(request) + len(head) + length)
    writer.close()


def memory(pid):
    """What /proc says of the process, in kB."""
    wanted = ("VmRSS", "RssAnon", "RssFile", "RssShmem", "VmHWM", "Threads")
    out = {}
    with open(f"/proc/{pid}/status") as status:
        for line in status:
            key, _, value = line.partition(":")
            if key in wanted:
                out[key] = int(value.split()[0])
    with open(f"/proc/{pid}/smaps_rollup") as rollup:
        for line in rollup:
            key, _, value = line.partition(":")
            if key in ("Pss", "Private_Dirty", "Private_Clean"):
                out[key] = int(value.split()[0])
    return out


def settled(pid):
    """The memory once it has stopped moving: work in the background (the
    passive audit, writes of the store) ends a moment after the traffic."""
    last = memory(pid)
    for _ in range(60):
        time.sleep(1)
        now = memory(pid)
        if abs(now["RssAnon"] - last["RssAnon"]) < 64:
            return now
        last = now
    return last


async def main():
    args = sys.argv[1:]
    extra = []
    if "--" in args:
        at = args.index("--")
        args, extra = args[:at], args[at + 1 :]
    desktop = "--desktop" in args
    args = [a for a in args if a != "--desktop"]
    if not args:
        raise SystemExit(__doc__)
    binary = os.path.abspath(args[0])
    count = int(args[1]) if len(args) > 1 else 100_000
    origin = await asyncio.start_server(origin_client, "127.0.0.1", 0)
    origin_port = origin.sockets[0].getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="wp-mem-") as data_dir:
        # A port the system gives, released just before the proxy takes it.
        import socket

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            proxy_port = probe.getsockname()[1]
        command = [binary, "--data-dir", data_dir, "proxy", "--port", str(proxy_port)] + extra
        env = dict(os.environ)
        if desktop:
            # A private instance: its own data directory and proxy port.
            command = [binary, "--data-dir", data_dir] + extra
            env["WEBPROBE_PORT"] = str(proxy_port)
        proxy = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env
        )
        lines = [0]

        def drain(stream, counter):
            for _ in stream:
                if counter is not None:
                    counter[0] += 1

        threading.Thread(target=drain, args=(proxy.stdout, lines), daemon=True).start()
        threading.Thread(target=drain, args=(proxy.stderr, None), daemon=True).start()
        try:
            # Long enough for a start under a heap profiler.
            for _ in range(1800):
                try:
                    _, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
                    writer.close()
                    break
                except OSError:
                    await asyncio.sleep(0.1)
            else:
                raise SystemExit("the proxy did not start")
            # A few exchanges first: what the first use of each part costs
            # is not a cost per exchange.
            warm_up, sizes = 200, []
            await send(proxy_port, origin_port, range(warm_up), sizes)
            before = await asyncio.to_thread(settled, proxy.pid)
            sizes.clear()
            started = time.monotonic()
            numbers = range(warm_up, warm_up + count)
            await asyncio.gather(
                *(
                    send(proxy_port, origin_port, numbers[n::CONNECTIONS], sizes)
                    for n in range(CONNECTIONS)
                )
            )
            seconds = time.monotonic() - started
            after = await asyncio.to_thread(settled, proxy.pid)
            per_exchange = {
                key: round((after[key] - before[key]) * 1024 / count)
                for key in ("VmRSS", "RssAnon", "RssFile", "RssShmem", "Pss")
            }
            print(
                json.dumps(
                    {
                        "command": " ".join(command[3:]),
                        "exchanges": count,
                        "bytes_per_exchange_on_the_wire": round(sum(sizes) / len(sizes)),
                        "exchanges_per_second": round(count / seconds),
                        "lines_printed": lines[0],
                        "before_kb": before,
                        "after_kb": after,
                        "bytes_per_exchange": per_exchange,
                    },
                    indent=1,
                )
            )
        finally:
            proxy.stdin.close()
            try:
                proxy.wait(timeout=60)
            except subprocess.TimeoutExpired:
                proxy.kill()
    origin.close()


asyncio.run(main())
