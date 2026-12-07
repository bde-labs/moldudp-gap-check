from typing import List, NamedTuple, Optional

from . import rules
from .model import Header, Packet, header_of, session_text, split_messages


class Finding(NamedTuple):
    severity: str
    code: str
    line: int
    reason: str
    requests: List[str]


def requests_for(session: bytes, first: int, total: int) -> List[str]:
    """Request Packet fields (session, first sequence, count) split at 65535 messages."""
    if total <= 0:
        return []
    label = session_text(session)
    parts = (total + rules.MAX_REQUEST - 1) // rules.MAX_REQUEST
    shown = min(parts, rules.MAX_REQUEST_LINES)
    lines: List[str] = []
    for index in range(shown):
        asked = index * rules.MAX_REQUEST
        size = min(rules.MAX_REQUEST, total - asked)
        lines.append("request: session %s first %d count %d" % (label, first + asked, size))
    if parts > rules.MAX_REQUEST_LINES:
        lines.append("request: ... %d more requests of up to %d" % (parts - rules.MAX_REQUEST_LINES, rules.MAX_REQUEST))
    return lines


def itch_findings(packet: Packet, messages: List[bytes]) -> List[Finding]:
    found: List[Finding] = []
    for index, body in enumerate(messages, 1):
        if len(body) == 0:
            continue
        kind = chr(body[0]) if 32 <= body[0] <= 126 else "?"
        want = rules.ITCH_LENGTHS.get(kind)
        if want is None:
            found.append(Finding("error", "itch-unknown-type", packet.line, "message %d starts with byte %d (%s), which is not in the ITCH 5.0 table" % (index, body[0], kind), []))
        elif want != len(body):
            found.append(Finding("error", "itch-length", packet.line, "message %d type %s has length %d; the table says %d" % (index, kind, len(body), want), []))
    return found


class Result(NamedTuple):
    findings: List[Finding]
    packets: int
    messages: int


def analyze(packets: List[Packet], itch: bool) -> Result:
    found: List[Finding] = []
    total = 0
    session: Optional[bytes] = None
    expected = 0
    ended = False
    for packet in packets:
        head: Optional[Header] = header_of(packet.data)
        if head is None:
            found.append(Finding("error", "packet-shape", packet.line, "%d bytes; a packet needs at least %d for the header" % (len(packet.data), rules.HEADER_LEN), []))
            continue
        is_data = head.count not in (rules.HEARTBEAT, rules.END_OF_SESSION)
        messages: List[bytes] = []
        if is_data:
            messages, problem = split_messages(packet.data, head.count)
            if problem is not None:
                found.append(Finding("error", "packet-shape", packet.line, problem, []))
                messages = []
            elif itch:
                found += itch_findings(packet, messages)
            total += len(messages)
        if session is None or head.session != session:
            if session is not None:
                found.append(Finding("error", "session-change", packet.line, "session %s differs from %s; MoldUDP64 says to abort and report; the new session is used from here" % (session_text(head.session), session_text(session)), []))
            session, expected, ended = head.session, head.sequence, False
        if head.sequence > expected:
            code = "gap" if is_data else "gap-seen-by-heartbeat"
            missing = head.sequence - expected
            reason = "expected sequence %d, got %d; missing %d messages (%d to %d)" % (expected, head.sequence, missing, expected, head.sequence - 1)
            found.append(Finding("error", code, packet.line, reason, requests_for(head.session, expected, missing)))
        elif head.sequence < expected:
            found.append(Finding("warning", "behind-expected", packet.line, "expected sequence %d, got %d; %s" % (expected, head.sequence, rules.BEHIND_TEXT), []))
        if is_data:
            if ended:
                found.append(Finding("error", "data-after-end", packet.line, "a data packet follows an End of Session packet in the same session", []))
            expected = max(expected, head.sequence + head.count)
        elif head.count == rules.END_OF_SESSION:
            ended = True
    return Result(found, len(packets), total)


def has_errors(found: List[Finding]) -> bool:
    return any(f.severity == "error" for f in found)


def render(result: Result) -> str:
    lines: List[str] = []
    for f in result.findings:
        lines.append("finding: %s %s line %d: %s" % (f.severity, f.code, f.line, f.reason))
        lines += ["  " + r for r in f.requests]
    errors = sum(1 for f in result.findings if f.severity == "error")
    lines.append("packets: %d, messages: %d, findings: %d errors, %d warnings" % (result.packets, result.messages, errors, len(result.findings) - errors))
    return "".join(x + chr(10) for x in lines)
