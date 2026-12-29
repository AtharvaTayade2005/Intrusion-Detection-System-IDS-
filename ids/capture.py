"""Get packets from a live interface or a saved capture and pass each one to handle()."""

import ctypes
import struct
import sys
import time

from scapy.all import PcapReader, conf, sniff

BUFFER = 8 * 1024 * 1024  # bytes that can wait while we are busy


def live(iface, handle, on_drop, seconds=None) -> int:
    """Listen until Ctrl+C or the time limit. Return how many packets were dropped.

    Once a second, if packets were dropped, call on_drop(total so far).
    """
    sock = _open(iface)
    total = 0
    end = None if seconds is None else time.monotonic() + seconds
    try:
        while end is None or time.monotonic() < end:
            sniff(opened_socket=sock, prn=handle, store=False, timeout=1, chainCC=True)
            total = _report_drops(sock, total, on_drop)
    except KeyboardInterrupt:
        total = _report_drops(sock, total, on_drop)
    finally:
        sock.close()
    return total


def replay(path, handle):
    with PcapReader(path) as packets:
        for packet in packets:
            handle(packet)


def _open(iface):
    conf.bufsize = BUFFER  # used on Linux, which may cap it (net.core.rmem_max)
    sock = conf.L2listen(iface=iface)
    if sys.platform == "win32":
        from scapy.libs.winpcapy import pcap_setbuff

        if pcap_setbuff(sock.pcap_fd.pcap, BUFFER) != 0:
            print("warning: Npcap kept its small buffer", file=sys.stderr)
    return sock


def _report_drops(sock, total, on_drop) -> int:
    drops = _read_drops(sock)
    # Npcap keeps a running total; Linux starts again from 0 after each read.
    new_total = drops if sys.platform == "win32" else total + drops
    if new_total > total:
        on_drop(new_total)
    return new_total


def _read_drops(sock) -> int:
    """Ask the operating system how many packets arrived faster than we read them."""
    if sys.platform == "win32":
        from scapy.libs.winpcapy import pcap_stat, pcap_stats

        stats = pcap_stat()
        if pcap_stats(sock.pcap_fd.pcap, ctypes.byref(stats)) != 0:
            raise OSError("Npcap could not report dropped packets")
        return stats.ps_drop
    SOL_PACKET, PACKET_STATISTICS = 263, 6  # not named in Python's socket module
    _received, dropped = struct.unpack("II", sock.ins.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
    return dropped
