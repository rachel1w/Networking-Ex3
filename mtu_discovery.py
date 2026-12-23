import argparse
import itertools
import time
from scapy.all import ICMP, IP, sr1

IP_HEADER_SIZE = 20
ICMP_HEADER_SIZE = 8
MIN_PACKET_SIZE = IP_HEADER_SIZE + ICMP_HEADER_SIZE
PROBE_TIMEOUT = 1  # seconds to wait for an answer to one probe
PROBE_DELAY = 0.1  # seconds to sleep after each probe
PROBE_ATTEMPTS = 2
MAX_PACKET_SIZE = 65535

# Possible results of a single probe
FITS = "fits"
TOO_BIG = "too_big"
NO_REPLY = "no_reply"

_seq_counter = itertools.count(1)


def send_probe(ip_addr, size):
    payload = b"\x00" * (size - MIN_PACKET_SIZE)
    packet = (
        IP(dst=ip_addr, flags="DF") / ICMP(type=8, seq=next(_seq_counter)) / payload
    )

    try:
        reply = sr1(packet, timeout=PROBE_TIMEOUT, verbose=0)
    except OSError:
        return TOO_BIG, None
    time.sleep(PROBE_DELAY)

    if reply is None or not reply.haslayer(ICMP):
        return NO_REPLY, None

    icmp = reply[ICMP]
    if icmp.type == 0:
        return FITS, None
    if icmp.type == 3 and icmp.code == 4:
        hint = getattr(icmp, "nexthopmtu", 0) or None
        return TOO_BIG, hint

    return NO_REPLY, None  # any other ICMP message


def probe(ip_addr, size):
    for _ in range(PROBE_ATTEMPTS):
        result, hint = send_probe(ip_addr, size)
        if result != NO_REPLY:
            return result, hint
    return NO_REPLY, None


def discover_mtu(ip_addr):
    result, _ = probe(ip_addr, MIN_PACKET_SIZE)  # ping
    if result != FITS:
        raise RuntimeError(f"{ip_addr} does not answer ICMP Echo - cannot discover MTU")

    low, high = MIN_PACKET_SIZE, MAX_PACKET_SIZE + 1
    guess = None
    while high - low > 1:
        if guess is not None and low < guess < high:
            high = guess + 1
            size = guess
        else:
            size = (low + high) // 2

        result, hint = probe(ip_addr, size)
        if result == FITS:
            low = size
            guess = None
        else:
            high = size
            guess = hint

    return low


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ip", type=str, help="IP address to discover MTU for")
    args = parser.parse_args()
    mtu = discover_mtu(args.ip)
    print(f"MTU: {mtu}")
