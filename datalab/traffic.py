"""The honest traffic: servers and clients that work like real programs, with thinking pauses, several connections, retries and
timeouts. Runs inside the hosts of the lab with nothing but the standard library.

    traffic.py serve <begin> <end> <folder> <host>             the services of a server
    traffic.py sink <begin> <end> <folder> <host>              on every host: receives streams that nobody answers
    traffic.py client <begin> <end> <folder> <job as JSON>     one job of plan.py

begin, end: seconds of time.monotonic(), which is the same clock in the whole lab. Every client writes for each second how many requests
it has made in it, and how many of them were answered in time. A request belongs to the second in which it was made."""
import asyncio
from collections import defaultdict, deque
from contextlib import ExitStack
import json
import os
from pathlib import Path
import random
import signal
import socket
import struct
import sys
import threading
import time

if __package__:
    from .client_observation import CROWD_RNG, Observations, ReplyWindow
else:  # Launched directly on a lab host
    from client_observation import CROWD_RNG, Observations, ReplyWindow

WEB, DNS, CACHE, VOICE, STREAM = 80, 53, 6379, 5004, 5005
CHUNK = bytes(65536)
PATIENCE = 10                   # Seconds until somebody gives up a page
STALLED = 3                     # A transfer without any progress for this long does not work
TRIES = (1, 2, 2)               # A resolver asks again after these pauses
NOTE = struct.Struct("!d12s")   # When a packet of a stream was sent, and by which job


class Log:
    """What a client has noticed, per second."""
    def __init__(self, begin):
        self.begin, self.lock = begin, threading.Lock()
        self.seconds = defaultdict(lambda: [0, 0, 0, []])

    def add(self, when, latency=None, size=0, count=1):
        """latency: seconds until the answer, or None if there was none."""
        with self.lock:
            row = self.seconds[int(when - self.begin)]
            row[0] += count
            row[2] += size
            if latency is not None:
                row[1] += count
                row[3].append(latency)

    def write(self, path):
        with open(path, "w", encoding="ascii") as file:
            file.write("second,asked,answered,bytes,median_ms,p95_ms\n")
            for second, (asked, answered, size, latencies) in sorted(self.seconds.items()):
                latencies.sort()
                median, p95 = (f"{latencies[int(len(latencies) * share)] * 1000:.2f}" if latencies else "" for share in (0.5, 0.95))
                file.write(f"{second},{asked},{answered},{size},{median},{p95}\n")


# ---- servers ----
async def serve_web(reader, writer):
    """GET /<bytes> sends so many bytes, POST /<bytes> takes them."""
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            method, path, _ = head.split(b"\r\n", 1)[0].split(b" ")
            size = left = int(path[1:])
            while method == b"POST" and left > 0:
                data = await reader.read(min(left, 1 << 18))
                if not data:
                    return
                left -= len(data)
            answer = size if method == b"GET" else 0
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n" % answer)
            while answer > 0:
                writer.write(CHUNK[:answer])
                answer -= len(CHUNK)
                await writer.drain()
            await writer.drain()
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
        pass
    finally:
        writer.close()


class Cache(asyncio.Protocol):
    """Every request says how long it is and how long the answer has to be."""
    def connection_made(self, transport):
        self.transport, self.data = transport, b""
        transport.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def data_received(self, data):
        self.data += data
        while len(self.data) >= 4:
            size, answer = struct.unpack_from("!HH", self.data)
            if len(self.data) < size:
                break
            self.data = self.data[size:]
            self.transport.write(CHUNK[:answer])  # One packet each, as without pipelining


class Answers(asyncio.DatagramProtocol):
    """DNS and voice. grows: an answer is longer than the question."""
    def __init__(self, grows):
        self.grows = grows

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, sender):
        self.transport.sendto(data + CHUNK[:40 + data[-1]] if self.grows and data else data, sender)


async def serve(begin, end, folder, host):
    loop = asyncio.get_running_loop()
    await asyncio.start_server(serve_web, "0.0.0.0", WEB, backlog=512)
    await loop.create_server(Cache, "0.0.0.0", CACHE, backlog=128)
    for port, grows in ((DNS, True), (VOICE, False)):
        await loop.create_datagram_endpoint(lambda grows=grows: Answers(grows), local_addr=("0.0.0.0", port))
    (folder / f"ready-{host}").touch()
    await asyncio.sleep(end + 5 - time.monotonic())


def sink(begin, end, folder, host):
    """Counts the packets of each stream in the second in which they were sent."""
    link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    link.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    link.bind(("", STREAM))
    link.settimeout(0.5)
    counts = defaultdict(lambda: [0, 0])
    while time.monotonic() < end + 2:
        try:
            data = link.recv(2048)
        except TimeoutError:
            continue
        if len(data) >= NOTE.size:  # A flood to the same port has no note, or a wrong one
            sent, name = NOTE.unpack_from(data)
            if begin - 5 < sent < end + 5 and name.startswith(b"c"):
                row = counts[(name.rstrip(b"\0").decode("ascii", "replace"), int(sent - begin))]
                row[0] += 1
                row[1] += len(data)
    with open(folder / f"sink-{host}.csv", "w", encoding="ascii") as file:
        file.write("job,second,received,bytes\n")
        file.writelines(f"{name},{second},{count},{size}\n" for (name, second), (count, size) in sorted(counts.items()))


# ---- clients ----
class Client:
    def __init__(self, begin, end, job):
        self.job, self.settings, self.server = job, job["settings"], job["address"]
        self.start = begin + job["start"]
        self.end = min(end, self.start + job["seconds"]) if job["seconds"] else end
        self.log, self.rng = Log(begin), random.Random(job["seed"])
        self.observations = None

    def goes_on(self):
        return time.monotonic() < self.end

    def pause(self, mean, rng=None):
        return asyncio.sleep(min((rng or self.rng).expovariate(1 / mean), 5 * mean, max(0, self.end - time.monotonic())))

    async def request(self, size, connection=None, method=b"GET", progress=None):
        """One request of a browser. Returns the connection, so that it can be used again."""
        reader, writer = connection or await asyncio.open_connection(self.server, WEB)
        try:
            writer.write(method + b" /%d HTTP/1.1\r\nHost: lab\r\nUser-Agent: Mozilla/5.0 (lab)\r\nAccept: */*\r\n\r\n" % size)
            left = size if method == b"POST" else 0
            while left > 0:
                writer.write(CHUNK[:left])
                await writer.drain()
                if progress:
                    progress(min(left, len(CHUNK)))
                left -= len(CHUNK)
            await reader.readuntil(b"\r\n\r\n")
            left = size if method == b"GET" else 0
            while left > 0:
                data = await reader.read(min(left, 1 << 18))
                if not data:
                    raise ConnectionResetError
                left -= len(data)
                if progress:
                    progress(len(data))
            return reader, writer
        except BaseException:
            writer.transport.abort()
            raise

    async def fetch(self, size, connection=None, patience=PATIENCE, *, identity=None):
        received = 0

        def progress(count):
            nonlocal received
            received += count

        begin = time.monotonic()
        status = "cutoff"
        try:
            work = self.request(size, connection, progress=progress if identity else None)
            connection = await asyncio.wait_for(work, patience)
            status = "ok"
        except TimeoutError:
            status = "timeout"
        except (OSError, asyncio.IncompleteReadError):
            status = "error"
        finally:
            observed = time.monotonic()
            answered = status == "ok"
            if status != "cutoff":
                self.log.add(begin, observed - begin if answered else None, size if answered else 0)
            if identity and self.observations:
                self.observations.record(*identity, begin, begin + patience, observed, status, size, received, answered)
        return connection if answered else None

    async def web(self):
        """Pages with several objects, over at most six connections at once, and time to read."""
        s = self.settings
        while self.goes_on():
            left = [round(min(self.rng.lognormvariate(0, 1.2) * s["size"], 1.5e6)) + 100 for _ in range(1 + self.rng.randrange(2 * s["objects"]))]

            async def connection():
                known = None
                while left:
                    known = await self.fetch(left.pop(), known)
                    if known and not s["keep_alive"]:
                        known[1].close()
                        known = None
                if known:
                    known[1].close()
            known = await self.fetch(left.pop())  # The page itself names the others
            if known:
                known[1].close()
            await asyncio.gather(*(connection() for _ in range(min(6, len(left)))))
            await self.pause(s["think"])

    async def crowd(self):
        async def user(number):
            rng = random.Random(f"{self.job['seed']}/{CROWD_RNG}/{number}")
            request = 0
            await self.pause(self.settings["think"], rng)
            while self.goes_on():
                request += 1
                size = round(rng.lognormvariate(0, 0.8) * self.settings["size"]) + 100
                known = await self.fetch(size, identity=(number, request))
                if known:
                    known[1].close()
                await self.pause(self.settings["think"], rng)
        await asyncio.gather(*(user(n + 1) for n in range(self.settings["users"])))

    async def segments(self):
        """A film in pieces of some seconds: honest pulses."""
        s, known = self.settings, None
        due = time.monotonic()
        while self.goes_on():
            known = await self.fetch(round(s["bitrate"] * 1e6 / 8 * s["every"] * self.rng.uniform(0.7, 1.3)), known, 2 * s["every"])
            due = max(due + s["every"], time.monotonic())
            await asyncio.sleep(max(0, min(due, self.end) - time.monotonic()))

    async def transfer(self, method, size, seconds=None):
        """A large file. Works in a second if there was progress lately."""
        state = {"last": float("-inf"), "bytes": 0, "noted": 0}

        def progress(count):
            state["last"], state["bytes"] = time.monotonic(), state["bytes"] + count

        async def watch():
            while True:
                now = time.monotonic()
                await asyncio.sleep(1)
                self.log.add(now, 0 if time.monotonic() - state["last"] < STALLED else None, state["bytes"] - state["noted"])
                state["noted"] = state["bytes"]
        watcher = asyncio.ensure_future(watch())
        try:
            async with asyncio.timeout(max(0.1, min(seconds or 1e9, self.end - time.monotonic()))):
                _, writer = await self.request(size, method=method, progress=progress)
                writer.close()
                self.log.add(time.monotonic(), 0, state["bytes"] - state["noted"])  # The rest, or everything if it took less than a second
        except TimeoutError:
            pass  # The end of the session
        except (OSError, asyncio.IncompleteReadError):
            self.log.add(time.monotonic())  # A broken connection. Then the next one starts
        finally:
            watcher.cancel()

    async def _transfers(self, method):
        while self.goes_on():
            await self.transfer(method, round(self.settings["size"] * self.rng.uniform(0.5, 1.5)))
            await self.pause(self.settings["pause"])

    async def download(self):
        await self._transfers(b"GET")

    async def upload(self):
        await self._transfers(b"POST")

    async def backup(self):
        await self.transfer(b"POST", 1 << 40, self.end - time.monotonic())

    async def dns(self):
        """Questions at random times. Whoever gets no answer asks again, as every resolver does."""
        s, waiting, loop = self.settings, {}, asyncio.get_running_loop()

        class Link(asyncio.DatagramProtocol):
            def datagram_received(self, data, sender):
                answer = waiting.pop(struct.unpack_from("!I", data)[0], None) if len(data) > 4 else None
                if answer and not answer.done():
                    answer.set_result(True)

            def error_received(self, error):
                pass  # Nobody answers at the moment
        link, _ = await loop.create_datagram_endpoint(Link, remote_addr=(self.server, DNS))
        link.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)

        async def ask(number):
            begin, question = time.monotonic(), struct.pack("!I", number) + bytes(s["size"] - 5) + bytes([self.rng.randrange(256)])
            for patience in TRIES:
                waiting[number] = answer = loop.create_future()
                link.sendto(question)
                try:
                    await asyncio.wait_for(answer, patience)
                    return self.log.add(begin, time.monotonic() - begin, len(question))
                except TimeoutError:
                    continue
            waiting.pop(number, None)
            return self.log.add(begin)
        number, due, tasks = 0, time.monotonic(), set()
        while self.goes_on():
            while due <= time.monotonic():
                number, due = number + 1, due + self.rng.expovariate(s["rate"])
                task = asyncio.ensure_future(ask(number))
                tasks.add(task)
                task.add_done_callback(tasks.discard)
            await asyncio.sleep(max(0.001, min(due - time.monotonic(), 1)))
        await asyncio.gather(*tasks)

    resolver = dns

    async def voice(self):
        """Calls with 50 packets per second in both directions."""
        loop = asyncio.get_running_loop()
        replies = ReplyWindow(self.log, self.observations, 1, self.settings["size"])

        class Link(asyncio.DatagramProtocol):
            def datagram_received(self, data, sender):
                replies.reply(data[:8], time.monotonic(), len(data))

            def error_received(self, error):
                pass
        links = []
        try:
            for _ in range(self.settings["calls"]):
                links.append((await loop.create_datagram_endpoint(Link, remote_addr=(self.server, VOICE)))[0])
            number, due = 0, time.monotonic()
            while self.goes_on():
                now = time.monotonic()
                for call, link in enumerate(links, 1):
                    number += 1
                    name = struct.pack("!Q", number)
                    replies.sent(name, call, number, now)
                    link.sendto(name + bytes(self.settings["size"] - 8))
                replies.sweep(now)
                due += 0.02
                await asyncio.sleep(max(0, due - time.monotonic()))
            await replies.drain()
        finally:
            for link in links:
                link.close()
            replies.close()

    def _one_way(self):
        link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        link.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 21)
        link.connect((self.server, STREAM))
        name = self.job["id"].encode()

        def send(size):
            now = time.monotonic()
            try:
                link.send(NOTE.pack(now, name) + bytes(max(0, size - NOTE.size)))
            except OSError:  # The other computer is not there
                pass
            self.log.add(now, None, size)  # What has arrived is counted by the sink
        return send

    async def stream(self):
        """Video over UDP: all packets of a picture at once. Nobody answers."""
        s, send, due = self.settings, self._one_way(), time.monotonic()
        size = s["bitrate"] * 1e6 / 8 / s["fps"]
        while self.goes_on():
            left = size * self.rng.uniform(0.5, 1.5) * (4 if self.rng.random() < 1 / s["fps"] else 0.95)  # Now and then a whole picture
            while left > 0:
                send(min(s["size"], max(60, round(left))))
                left -= s["size"]
            due += 1 / s["fps"]
            await asyncio.sleep(max(0, due - time.monotonic()))

    async def syslog(self):
        send = self._one_way()
        while self.goes_on():
            send(round(self.settings["size"] * self.rng.uniform(0.5, 1.5)))
            await self.pause(1 / self.settings["rate"])

    async def ping(self):
        link, me = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP), os.getpid() & 0xFFFF
        replies = ReplyWindow(self.log, self.observations, 2, self.settings["size"])
        link.setblocking(False)

        def read():
            while True:
                try:
                    data = link.recv(2048)
                except OSError:
                    return
                if len(data) < 28:
                    continue
                kind, _, _, name, number = struct.unpack_from("!BBHHH", data, 20)
                if kind == 0 and name == me:
                    replies.reply(number, time.monotonic(), len(data), headers=28)
        loop = asyncio.get_running_loop()
        loop.add_reader(link, read)
        request = 0
        try:
            while self.goes_on():
                request += 1
                number = request & 0xFFFF
                head = struct.pack("!BBHHH", 8, 0, 0, me, number) + bytes(self.settings["size"])
                total = sum(struct.unpack(f"!{len(head) // 2}H", head))
                total = (total >> 16) + (total & 0xFFFF)
                now = time.monotonic()
                replies.sent(number, 1, request, now)
                try:
                    link.sendto(head[:2] + struct.pack("!H", ~(total + (total >> 16)) & 0xFFFF) + head[4:], (self.server, 0))
                except OSError:
                    replies.send_error(number, time.monotonic())
                replies.sweep(now)
                await asyncio.sleep(self.settings["every"])
            await replies.drain()
        finally:
            loop.remove_reader(link)
            link.close()
            replies.close()

    def cache(self):
        """Many small questions over a few connections that stay open. Threads, because asyncio is too slow for this."""
        s, threads = self.settings, []
        rate = s["rate"] / s["connections"]

        def connection():
            while self.goes_on():
                waiting = deque()
                try:
                    link = socket.create_connection((self.server, CACHE), 5)
                    link.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    link.settimeout(0.002)
                    question, got, due, heard = struct.pack("!HH", s["size"], s["answer"]) + bytes(s["size"] - 4), 0, time.monotonic(), time.monotonic()
                    while (self.goes_on() or waiting) and time.monotonic() - heard < STALLED:
                        now = time.monotonic()
                        while due <= now and len(waiting) < 2000 and self.goes_on():
                            waiting.append(now)
                            link.sendall(question)
                            due += 1 / rate
                        due = max(due, now - 0.2)  # Whoever was held up does not catch up with everything
                        try:
                            data = link.recv(65536)
                        except TimeoutError:
                            heard = heard if waiting else time.monotonic()
                            continue
                        if not data:
                            break
                        got, heard = got + len(data), time.monotonic()
                        while got >= s["answer"] and waiting:
                            got -= s["answer"]
                            sent = waiting.popleft()
                            self.log.add(sent, heard - sent, s["answer"])
                    link.close()
                except OSError:
                    self.log.add(time.monotonic())
                    time.sleep(0.5)
                for sent in waiting:
                    self.log.add(sent)
        for _ in range(s["connections"]):
            threads.append(threading.Thread(target=connection, daemon=True))
            threads[-1].start()
        for thread in threads:
            thread.join(max(0.1, self.end + 5 - time.monotonic()))

    def run(self, path):
        def stop(*_):
            raise SystemExit
        signal.signal(signal.SIGTERM, stop)
        with ExitStack() as stack:
            if self.job["profile"] in ("crowd", "voice", "ping"):
                output = path.with_name(f"observation-{self.job['id']}.csv")
                file = stack.enter_context(output.open("x", encoding="ascii", newline=""))
                self.observations = Observations(file, self.log.begin, self.job)
            try:
                time.sleep(max(0, self.start - time.monotonic()))
                work = getattr(self, self.job["profile"])()
                if work is not None:
                    asyncio.run(work)
            finally:
                self.log.write(path)


def main():
    mode, begin, end, folder, what = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), Path(sys.argv[4]), sys.argv[5]
    if mode == "serve":
        asyncio.run(serve(begin, end, folder, what))
    elif mode == "sink":
        sink(begin, end, folder, what)
    else:
        job = json.loads(what)
        Client(begin, end, job).run(folder / f"client-{job['id']}.csv")


if __name__ == "__main__":
    main()
