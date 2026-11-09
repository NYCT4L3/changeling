"""
Manual HTTP/2 frame parser — reads just enough of the binary frame format
(RFC 9113) to extract SETTINGS frame data for fingerprinting. Same philosophy
as tls_parser.py and http_parser.py: parse the raw bytes directly rather than
pull in a full HTTP/2 stack, so nothing normalizes away the ordering signal
the fingerprint depends on.

Frame header (9 bytes, every HTTP/2 frame starts with this):
  [3 bytes length][1 byte type][1 byte flags][4 bytes stream ID (top bit reserved)]

SETTINGS frame (type 0x04): payload is a sequence of 6-byte entries,
  [2 bytes setting ID][4 bytes value], repeated. Always applies to stream 0
  (the whole connection), never an individual stream.

The fixed 24-byte client connection preface ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
always comes first and is NOT a frame — it must be stripped before frame
parsing starts.
"""

import struct
from dataclasses import dataclass
from typing import Optional

CONNECTION_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
FRAME_TYPE_HEADERS = 0x01
FRAME_TYPE_SETTINGS = 0x04
FRAME_TYPE_CONTINUATION = 0x09
FLAG_END_HEADERS = 0x04
FLAG_PADDED = 0x08
FLAG_PRIORITY = 0x20

# IANA-registered HTTP/2 SETTINGS parameter IDs (RFC 9113 section 6.5.2).
SETTINGS_PARAM_NAME = {
    0x01: "HEADER_TABLE_SIZE",
    0x02: "ENABLE_PUSH",
    0x03: "MAX_CONCURRENT_STREAMS",
    0x04: "INITIAL_WINDOW_SIZE",
    0x05: "MAX_FRAME_SIZE",
    0x06: "MAX_HEADER_LIST_SIZE",
}


class SettingsFrame:
    def __init__(self) -> None:
        self.settings: list[tuple[int, int]] = []  # [(id, value), ...] original order


def strip_connection_preface(data: bytes) -> bytes:
    """Remove the fixed 24-byte client preface if present, so frame parsing
    starts at the first real frame header."""
    if data.startswith(CONNECTION_PREFACE):
        return data[len(CONNECTION_PREFACE):]
    return data


def parse_settings_frame(data: bytes) -> Optional[SettingsFrame]:
    """Parse the first frame in `data` (after the connection preface has
    already been stripped) as a SETTINGS frame. Returns None if the first
    frame isn't type SETTINGS, or if `data` is too short to contain a full
    frame header."""
    if len(data) < 9:
        return None

    length = int.from_bytes(data[0:3], "big")
    frame_type = data[3]
    # flags = data[4]; stream_id = data[5:9] — not needed for fingerprinting

    if frame_type != FRAME_TYPE_SETTINGS:
        return None

    payload = data[9:9 + length]
    frame = SettingsFrame()
    for i in range(0, len(payload) - 5, 6):
        setting_id, value = struct.unpack("!HI", payload[i:i + 6])
        frame.settings.append((setting_id, value))

    return frame


@dataclass(frozen=True)
class Frame:
    frame_type: int
    flags: int
    stream_id: int
    payload: bytes
    raw: bytes      # header + payload, for parse_settings_frame()


def iter_frames(data: bytes) -> list[Frame]:
    """Split `data` (connection preface already stripped) into frames; stops
    at a truncated trailing frame."""
    frames: list[Frame] = []
    pos = 0
    while pos + 9 <= len(data):
        length = int.from_bytes(data[pos:pos + 3], "big")
        if pos + 9 + length > len(data):
            break
        stream_id = int.from_bytes(data[pos + 5:pos + 9], "big") & 0x7FFFFFFF
        frames.append(Frame(data[pos + 3], data[pos + 4], stream_id, data[pos + 9:pos + 9 + length],
                            data[pos:pos + 9 + length]))
        pos += 9 + length
    return frames


def _header_block_fragment(frame: Frame) -> bytes:
    payload = frame.payload
    if frame.frame_type == FRAME_TYPE_HEADERS:
        if frame.flags & FLAG_PADDED and payload:
            pad = payload[0]
            payload = payload[1:len(payload) - pad] if pad < len(payload) else b""
        if frame.flags & FLAG_PRIORITY:
            payload = payload[5:]
    return payload


def decode_first_request_headers(frames: list[Frame]) -> Optional[list[tuple[str, str]]]:
    """HPACK-decode the first HEADERS block (with any CONTINUATION frames) the
    client sent, in wire order, pseudo-headers included. Returns None if no
    complete block is present or it doesn't decode."""
    from hpack import Decoder  # optional dependency: only needed for decrypted HTTP/2

    block = bytearray()
    collecting = False
    for frame in frames:
        if not collecting:
            if frame.frame_type != FRAME_TYPE_HEADERS:
                continue
            collecting = True
        elif frame.frame_type != FRAME_TYPE_CONTINUATION:
            return None  # CONTINUATION must follow immediately (RFC 9113 6.10)
        block += _header_block_fragment(frame)
        if frame.flags & FLAG_END_HEADERS:
            try:
                return [(str(n), str(v)) for n, v in Decoder().decode(bytes(block), raw=False)]
            except Exception:
                return None
    return None
