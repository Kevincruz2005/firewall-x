"""Numbered Ethernet frames sent from the host to the guest's e1000.

QEMU's dgram netdev binds the guest port and exchanges raw frames with the host
port, one frame per UDP datagram. Every send is logged with its number and host
time in wire.log, so the judge can name each frame it later finds in memory.
Every frame the card transmits back (the supervisor's probes) is logged in
card.log with the first 64 bytes in hex, so the judge can see what a probe
put on the wire.
"""

import re
import select
import socket
import threading
import time

INTERVAL_S = 0.4
TAG = b"STRAY-DMA-FROM-THE-WIRE #"
NUMBER = re.compile(rb"STRAY-DMA-FROM-THE-WIRE #(\d{1,9})")
ETHERTYPE = b"\x88\xb5"  # IEEE local experimental
SOURCE = bytes.fromhex("525400fe0001")
FRAME_BYTES = 60


def frame(number):
    payload = TAG + str(number).encode("ascii")
    data = b"\xff" * 6 + SOURCE + ETHERTYPE + payload
    return data + b"\0" * max(0, FRAME_BYTES - len(data))


def numbers(blob):
    """Frame numbers present in a memory image, in order of appearance."""
    return [int(match.group(1)) for match in NUMBER.finditer(blob)]


def _free_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]
    finally:
        probe.close()


class WireSender:
    """Send one numbered frame every INTERVAL_S once begin() is called."""

    def __init__(self, log_path, interval=INTERVAL_S):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.host_port = self.socket.getsockname()[1]
        self.guest_port = _free_port()
        self.interval = interval
        self.log_path = log_path
        self.started = threading.Event()
        self.stopped = threading.Event()
        self.sent = 0
        self.card_log = log_path.with_name("card.log")
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.listener = threading.Thread(target=self._listen, daemon=True)
        self.thread.start()
        self.listener.start()

    @property
    def ports(self):
        return f"{self.guest_port}:{self.host_port}"

    def begin(self):
        self.started.set()

    def _loop(self):
        with open(self.log_path, "x", encoding="ascii") as log:
            log.write(f"# interval_s={self.interval} frame_bytes={FRAME_BYTES}\n")
            while not self.started.wait(0.05):
                if self.stopped.is_set():
                    return
            origin = time.monotonic()
            while not self.stopped.is_set():
                self.sent += 1
                self.socket.sendto(frame(self.sent), ("127.0.0.1", self.guest_port))
                log.write(f"{self.sent} {time.monotonic() - origin:.3f}\n")
                log.flush()
                self.stopped.wait(self.interval)

    def _listen(self):
        origin = time.monotonic()
        with open(self.card_log, "x", encoding="ascii") as log:
            log.write("# frames transmitted by the card: number seconds first-64-bytes-hex\n")
            received = 0
            while not self.stopped.is_set():
                ready, _, _ = select.select([self.socket], [], [], 0.05)
                if not ready:
                    continue
                data, _ = self.socket.recvfrom(65536)
                received += 1
                log.write(f"{received} {time.monotonic() - origin:.3f} {data[:64].hex()}\n")
                log.flush()

    def stop(self):
        self.stopped.set()
        self.thread.join(timeout=5)
        self.listener.join(timeout=5)
        self.socket.close()
