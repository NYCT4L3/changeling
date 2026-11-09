"""A stand-in for Wireshark's dumpcap, for tests (run as [sys.executable, this file]).

  -D                    prints the interfaces (FAKE_DUMPCAP_IFACES, default "wlo1", "lo (Loopback)")
  -i I -w F [-b duration:N] [-a duration:M] [-f FILTER] [-q]
                        "captures": every FAKE_DUMPCAP_TICK seconds (default 0.2) it copies the next pcap of
                        FAKE_DUMPCAP_SOURCES (os.pathsep-separated) into dumpcap's ring naming
                        (<stem>_NNNNN_YYYYmmddHHMMSS.pcapng next to F); without -b it writes F once.
                        Exits 0 after -a seconds or on SIGINT (Windows: SIGBREAK).
  FAKE_DUMPCAP_MODE     denied | badfilter | die_after=K | truncate_last
  FAKE_DUMPCAP_ARGV     a file to write the argv to (JSON), to check what was passed
"""

import json
import os
import shutil
import signal
import struct
import sys
import time
from pathlib import Path

stop = False


def _on_signal(signum, frame):
    global stop
    stop = True


def main(argv):
    if os.environ.get("FAKE_DUMPCAP_ARGV"):
        Path(os.environ["FAKE_DUMPCAP_ARGV"]).write_text(json.dumps(argv))
    ifaces = os.environ.get("FAKE_DUMPCAP_IFACES", "wlo1|lo (Loopback)").split("|")
    if "-D" in argv:
        for n, line in enumerate(ifaces, 1):
            print(f"{n}. {line}")
        return 0
    opts = {}
    i = 0
    while i < len(argv):
        if argv[i] in ("-i", "-w", "-b", "-a", "-f"):
            opts.setdefault(argv[i], []).append(argv[i + 1])
            i += 2
        else:
            i += 1
    mode = os.environ.get("FAKE_DUMPCAP_MODE", "")
    iface = opts.get("-i", [""])[0]
    # Like the real dumpcap: "Capturing on" comes FIRST, then it opens the interface and
    # compiles the filter, and only after both succeed does it create the first output file.
    sys.stderr.write(f"Capturing on '{iface}'\n")
    sys.stderr.flush()
    time.sleep(0.05)
    if mode == "denied":
        sys.stderr.write("dumpcap: You don't have permission to capture on that device "
                         "(socket: Operation not permitted)\n")
        return 2
    if iface not in [line.split(" ")[0] for line in ifaces]:
        sys.stderr.write(f"dumpcap: The capture session could not be initiated on interface '{iface}' "
                         "(No such device exists).\n")
        return 2
    if mode == "badfilter":
        sys.stderr.write(f"dumpcap: Invalid capture filter \"{opts.get('-f', [''])[0]}\" for interface '{iface}'.\n")
        return 2
    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _on_signal)

    target = Path(opts["-w"][0])
    ring = any(b.startswith("duration:") for b in opts.get("-b", []))
    max_s = next((float(a.split(":")[1]) for a in opts.get("-a", []) if a.startswith("duration:")), 3600.0)
    tick = float(os.environ.get("FAKE_DUMPCAP_TICK", "0.2"))
    sources = [s for s in os.environ.get("FAKE_DUMPCAP_SOURCES", "").split(os.pathsep) if s]
    die_after = int(mode.split("=")[1]) if mode.startswith("die_after=") else None

    started = time.monotonic()
    written = []
    if ring and not sources:      # real dumpcap creates file 1 as soon as the capture is open
        empty = target.parent / f"{target.stem}_00001_{time.strftime('%Y%m%d%H%M%S')}.pcapng"
        empty.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        written.append(empty)
    next_at = started
    while not stop and time.monotonic() - started < max_s:
        if time.monotonic() >= next_at and len(written) < len(sources):
            if die_after is not None and len(written) >= die_after:
                sys.stderr.write("dumpcap: Error while capturing packets: interface went down\n")
                return 1
            src = sources[len(written)]
            if ring:
                stamp = time.strftime("%Y%m%d%H%M%S")
                dest = target.parent / f"{target.stem}_{len(written) + 1:05d}_{stamp}.pcapng"
            else:
                dest = target
            shutil.copyfile(src, dest)
            written.append(dest)
            next_at += tick
        time.sleep(0.02)
    if mode == "truncate_last" and written:
        data = written[-1].read_bytes()
        written[-1].write_bytes(data[: len(data) // 2 + 7])
    sys.stderr.write(f"Packets captured: {len(written)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
