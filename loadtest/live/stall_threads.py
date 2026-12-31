#!/usr/bin/env python3
"""Shows how a short stall under a steady load changes the server's thread count.

Starts a dev server in an empty directory, sends an open-loop mix of new sessions, sign-in,
userinfo and user lookup, stops the server with SIGSTOP for each stall, and prints the
threads and jemalloc's figures before and after. Requests that wait during a stall
arrive together after it, as from real clients.

Usage: stall_threads.py <hearth binary, --features dev-endpoints> [--rate 300]
       [--stalls 2,5] [--hold 25] [--conns 500]
"""
import argparse
import asyncio
import json
import os
import signal
import socket
import subprocess
import tempfile
import time

MIX = ["session"] * 13 + ["login"] * 3 + ["userinfo"] * 3 + ["lookup"]
PASSWORD = "Correct-horse-battery-9"


class Client:
    def __init__(self, port, realm, admin):
        self.port, self.realm, self.admin = port, realm, admin
        self.reader = self.writer = None

    async def call(self, method, path, body=None, token=None, form=False):
        if self.writer is None:
            self.reader, self.writer = await asyncio.open_connection("127.0.0.1", self.port)
        payload = b"" if body is None else (body if form else json.dumps(body)).encode()
        kind = "application/x-www-form-urlencoded" if form else "application/json"
        head = (f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                f"Content-Type: {kind}\r\nContent-Length: {len(payload)}\r\n")
        if self.realm:
            head += f"X-Realm-ID: {self.realm}\r\n"
        if token:
            head += f"Authorization: Bearer {token}\r\n"
        self.writer.write(head.encode() + b"\r\n" + payload)
        top = await self.reader.readuntil(b"\r\n\r\n")
        status, length, chunked, close = int(top[9:12]), 0, False, False
        for line in top.lower().split(b"\r\n"):
            if line.startswith(b"content-length:"):
                length = int(line[15:])
            chunked |= line == b"transfer-encoding: chunked"
            close |= line == b"connection: close"
        data = b""
        while chunked:
            size = int(await self.reader.readline(), 16)
            data += (await self.reader.readexactly(size + 2))[:size]
            if size == 0:
                break
        data += await self.reader.readexactly(length)
        if close:
            self.writer.close()
            self.writer = None
        return status, data


class Load:
    def __init__(self, port, args):
        self.port, self.args = port, args
        self.latencies, self.failed, self.sent = [], {}, 0

    async def setup(self):
        status, data = await Client(self.port, None, None).call("POST", "/admin/bootstrap", {})
        assert status == 200, data
        boot = json.loads(data)
        realm, admin = boot["realm_id"], boot["access_token"]
        self.realm, self.admin = realm, admin
        self.idle = []
        gate = asyncio.Semaphore(2)

        async def user(i):
            async with gate:
                c = Client(self.port, realm, admin)
                c.email = f"user{i}@example.com"
                status, data = await c.call(
                    "POST", "/admin/users", {"email": c.email, "display_name": "U"}, admin)
                assert status in (200, 201), data
                c.user = json.loads(data)["id"]
                if i < 20:
                    status, data = await c.call(
                        "POST", "/dev/seed-password",
                        {"user_id": c.user, "password": PASSWORD}, admin)
                    assert status < 300, data
                status, data = await c.call("POST", "/dev/seed-token", {"user_id": c.user}, admin)
                assert status < 300, data
                c.access = json.loads(data)["access_token"]
                self.idle.append(c)

        await asyncio.gather(*(user(i) for i in range(self.args.conns)))

    async def one(self, op):
        due = time.monotonic()
        while not self.idle:
            await asyncio.sleep(0.01)
        c = self.idle.pop(0)
        try:
            if op == "session":
                status, data = await c.call(
                    "POST", "/dev/seed-token", {"user_id": c.user}, self.admin)
            elif op == "login":
                n = self.sent % 20
                status, data = await c.call(
                    "POST", "/ui/realms/dev-realm/login",
                    f"email=user{n}%40example.com&password={PASSWORD}", form=True)
            elif op == "userinfo":
                status, data = await c.call("GET", "/userinfo", token=c.access)
            else:
                status, data = await c.call("GET", f"/admin/users/{c.user}", token=self.admin)
        except (OSError, asyncio.IncompleteReadError) as e:
            status, data, c.writer = 0, str(e).encode(), None
        if status >= 400 or status == 0:
            key = f"{op} {status}"
            if key not in self.failed:
                print("  first", key, data[:160])
            self.failed[key] = self.failed.get(key, 0) + 1
        self.latencies.append(time.monotonic() - due)
        self.idle.append(c)

    async def run(self):
        start, tasks = time.monotonic(), set()
        while True:
            await asyncio.sleep(0.001)
            while self.sent < (time.monotonic() - start) * self.args.rate:
                task = asyncio.create_task(self.one(MIX[self.sent * 7 % len(MIX)]))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
                self.sent += 1


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("hearth")
    p.add_argument("--rate", type=int, default=300)
    p.add_argument("--conns", type=int, default=500)
    p.add_argument("--hold", type=float, default=25)
    p.add_argument("--stalls", default="2,5")
    args = p.parse_args()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as work:
        with open(f"{work}/hearth.yaml", "w") as f:
            f.write(f"""server: {{ bind_address: "127.0.0.1", port: {port} }}
security: {{ load_test_unthrottled: true }}
storage: {{ data_dir: "{work}/data", fsync: true }}
oidc: {{ issuer: "http://127.0.0.1:{port}" }}
email: {{ transport: mailcatcher }}
metrics: {{ enabled: true }}
operational: {{ max_connections: 20000, max_connections_per_ip: 20000, header_read_timeout_secs: 600 }}
""")
        log = open(f"{work}/log", "w")
        server = subprocess.Popen(
            [os.path.realpath(args.hearth), "serve", "--dev", "--config", f"{work}/hearth.yaml"],
            cwd=work, stdout=log, stderr=log, env={**os.environ, "NO_PROXY": "*", "RUST_LOG": "error"})
        try:
            await measure(server, port, args)
        finally:
            server.send_signal(signal.SIGCONT)
            server.kill()
            server.wait()


async def measure(server, port, args):
    load = Load(port, args)
    for _ in range(200):
        try:
            await load.setup()
            break
        except ConnectionRefusedError:
            await asyncio.sleep(0.1)
    seen = {}

    def proc(name):
        with open(f"/proc/{server.pid}/status") as f:
            return next(int(line.split()[1]) for line in f if line.startswith(name))

    async def row(label):
        status, data = await Client(port, load.realm, None).call("GET", "/metrics")
        stats = {k: float(v) / 2**20 for k, v in (
            line.rsplit(" ", 1) for line in data.decode().splitlines()
            if line.startswith("hearth_allocator_"))}
        lat = sorted(load.latencies) or [0]
        load.latencies = []
        p = [lat[min(len(lat) - 1, int(len(lat) * q))] * 1e3 for q in (.5, .99, 1)]
        seen[label] = proc("Threads")
        print(f"{label:28} threads {proc('Threads'):4}  live "
              f"{stats['hearth_allocator_allocated_bytes']:6.1f}  tcache "
              f"{stats['hearth_allocator_tcache_bytes']:5.1f}  meta "
              f"{stats['hearth_allocator_metadata_bytes']:5.1f}  rss {proc('VmRSS') / 1024:6.1f} MiB"
              f"  p50 {p[0]:6.1f} p99 {p[1]:7.1f} max {p[2]:7.1f} ms  n {len(lat)}", flush=True)

    await row("after set-up")
    running = asyncio.create_task(load.run())
    await asyncio.sleep(args.hold)
    await row("steady load")
    for stall in args.stalls.split(","):
        server.send_signal(signal.SIGSTOP)
        await asyncio.sleep(float(stall))
        server.send_signal(signal.SIGCONT)
        await asyncio.sleep(3)
        await row(f"{stall} s stall, 3 s later")
        await asyncio.sleep(args.hold)
        await row(f"{stall} s stall, {args.hold + 3:.0f} s later")
    running.cancel()
    print("failed:", load.failed or "none")


asyncio.run(main())
