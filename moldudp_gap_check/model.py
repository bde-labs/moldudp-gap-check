from typing import List, NamedTuple, Optional, Tuple

from . import rules


class Packet(NamedTuple):
    line: int
    data: bytes


class Header(NamedTuple):
    session: bytes
    sequence: int
    count: int


def show(text: str) -> str:
    out = "".join(c if " " <= c <= "~" else "?" for c in text)
    return out if len(out) <= 40 else out[:40] + "..."


def session_text(raw: bytes) -> str:
    return "".join(chr(b) if 32 <= b <= 126 else "?" for b in raw)


def parse_packets(blob: bytes) -> Tuple[List[Packet], List[str]]:
    """Return (packets, problems). Each problem is 'LINE: reason'."""
    packets: List[Packet] = []
    problems: List[str] = []
    try:
        text = blob.decode("ascii")
    except UnicodeDecodeError:
        return [], ["1: the file is not ASCII text"]
    for number, raw in enumerate(text.split(chr(10)), 1):
        line = raw.strip()
        if line == "" or line.startswith("#"):
            continue
        digits = "".join(line.split())
        bad = [i for i, ch in enumerate(digits) if ch not in rules.HEX_DIGITS]
        if bad:
            problems.append("%d: not a hex digit at position %d" % (number, bad[0] + 1))
        elif len(digits) % 2 != 0:
            problems.append("%d: odd number of hex digits" % number)
        else:
            packets.append(Packet(number, bytes(int(digits[i:i + 2], 16) for i in range(0, len(digits), 2))))
    return packets, problems


def header_of(data: bytes) -> Optional[Header]:
    if len(data) < rules.HEADER_LEN:
        return None
    return Header(data[0:10], int.from_bytes(data[10:18], "big"), int.from_bytes(data[18:20], "big"))


def split_messages(data: bytes, count: int) -> Tuple[List[bytes], Optional[str]]:
    """Return (messages, problem) for the blocks after the 20-byte header."""
    messages: List[bytes] = []
    pos = rules.HEADER_LEN
    for index in range(1, count + 1):
        if pos + 2 > len(data):
            return messages, "message %d of %d has no 2-byte length before the end of the packet" % (index, count)
        size = int.from_bytes(data[pos:pos + 2], "big")
        if pos + 2 + size > len(data):
            return messages, "message %d of %d declares length %d but only %d bytes remain" % (index, count, size, len(data) - pos - 2)
        messages.append(data[pos + 2:pos + 2 + size])
        pos += 2 + size
    if pos != len(data):
        return messages, "%d bytes are left over after the %d declared messages" % (len(data) - pos, count)
    return messages, None
