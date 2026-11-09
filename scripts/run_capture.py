"""
CLI entry point for live traffic capture to a pcap file.
Usage: sudo python scripts/run_capture.py --interface eth0 --seconds 30 --out data/pcaps/capture.pcap [--filter "tcp port 443 or udp port 443"]

Captures for a fixed time, then writes the packets to --out. Analyze the
result with scripts/run_detection.py. Needs CAP_NET_RAW / root.
"""

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from changeling.capture.traffic_capture import capture_live_traffic, save_pcap, stop_capture  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Capture live traffic to a pcap file")
    parser.add_argument("--interface", default=None, help="interface to sniff (default: scapy's default)")
    parser.add_argument("--filter", default=None, help="BPF filter, applied at capture time")
    parser.add_argument("--seconds", type=float, default=30.0)
    parser.add_argument("--out", default="data/pcaps/capture.pcap")
    args = parser.parse_args(argv)

    packets = []
    try:
        capture = capture_live_traffic(args.interface, args.filter, packets.append)
    except PermissionError:
        print("error: live capture needs root / CAP_NET_RAW", file=sys.stderr)
        return 2
    print(f"Capturing for {args.seconds:g}s (Ctrl+C to stop early)...")
    try:
        time.sleep(args.seconds)
    except KeyboardInterrupt:
        pass
    stop_capture(capture)

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    save_pcap(packets, args.out)
    print(f"Wrote {len(packets)} packets to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
