import contextlib
import io
import os
import sys
import unittest
from typing import List, Optional, Sequence, Union

from moldudp_gap_check import rules
from moldudp_gap_check.checks import Finding, analyze, requests_for
from moldudp_gap_check.cli import main
from moldudp_gap_check.model import Packet, header_of, parse_packets, split_messages

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S1 = b"SESSION001"
S2 = b"OTHERSESS1"


def msg(kind: str, size: int) -> bytes:
    return bytes([ord(kind)]) + bytes([5] * (size - 1))


def pkt(session: bytes, seq: int, count: int, msgs: Sequence[bytes] = (), tail: bytes = b"") -> bytes:
    body = b"".join(len(m).to_bytes(2, "big") + m for m in msgs)
    return session + seq.to_bytes(8, "big") + count.to_bytes(2, "big") + body + tail


def text(*packets: bytes) -> str:
    return chr(10).join(p.hex() for p in packets) + chr(10)


def analyze_all(packets: Sequence[bytes], itch: bool = False) -> List[Finding]:
    return analyze([Packet(i + 1, p) for i, p in enumerate(packets)], itch).findings


def codes(packets: Sequence[bytes], itch: bool = False) -> List[str]:
    return [f.code for f in analyze_all(packets, itch)]


def run(args: List[str], stdin: Optional[Union[str, bytes]] = None) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        raw = stdin if isinstance(stdin, bytes) else stdin.encode("ascii")
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="ascii")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


class MoldTests(unittest.TestCase):
    def test_header_and_blocks(self) -> None:
        data = pkt(S1, 258, 2, [b"ab", b""])
        head = header_of(data)
        assert head is not None
        self.assertEqual((head.session, head.sequence, head.count), (S1, 258, 2))
        self.assertEqual(split_messages(data, 2), ([b"ab", b""], None))
        self.assertIsNone(header_of(bytes(19)))

    def test_packet_shape_findings(self) -> None:
        self.assertEqual(codes([bytes(19)]), ["packet-shape"])
        self.assertEqual(codes([pkt(S1, 1, 0)]), [])
        self.assertEqual(codes([pkt(S1, 1, 1, [b""])]), [])
        self.assertEqual(codes([pkt(S1, 1, 1, [b"abc"], b"x")]), ["packet-shape"])
        self.assertEqual(codes([pkt(S1, 1, 2, [b"abc"])]), ["packet-shape"])
        self.assertEqual(codes([pkt(S1, 1, 1, [b"abc"])[:-1]]), ["packet-shape"])
        self.assertEqual(codes([pkt(S1, 1, 1) + bytes([0])]), ["packet-shape"])
        self.assertEqual(analyze_all([bytes(5)])[0].line, 1)

    def test_heartbeat_and_end_packets_are_not_parsed_for_blocks(self) -> None:
        self.assertEqual(codes([pkt(S1, 1, 0, tail=b"junk")]), [])
        self.assertEqual(codes([pkt(S1, 1, 65535, tail=b"junk")]), [])
        self.assertEqual(analyze([Packet(1, pkt(S1, 1, 0))], False).messages, 0)

    def test_gap_range_and_next_expected(self) -> None:
        found = analyze_all([pkt(S1, 1, 2, [b"a", b"b"]), pkt(S1, 6, 1, [b"c"]), pkt(S1, 7, 1, [b"d"])])
        self.assertEqual([f.code for f in found], ["gap"])
        self.assertEqual(found[0].line, 2)
        self.assertIn("missing 3 messages (3 to 5)", found[0].reason)
        self.assertEqual(found[0].requests, ["request: session SESSION001 first 3 count 3"])

    def test_requests_split_at_65535(self) -> None:
        self.assertEqual(requests_for(S1, 10, 65535), ["request: session SESSION001 first 10 count 65535"])
        self.assertEqual(requests_for(S1, 10, 65536), ["request: session SESSION001 first 10 count 65535", "request: session SESSION001 first 65545 count 1"])
        many = requests_for(S1, 1, 65535 * 7 + 2)
        self.assertEqual(len(many), rules.MAX_REQUEST_LINES + 1)
        self.assertEqual(many[-1], "request: ... 3 more requests of up to 65535")
        self.assertEqual(requests_for(S1, 1, 0), [])
        exact_cap = requests_for(S1, 1, rules.MAX_REQUEST * rules.MAX_REQUEST_LINES)
        self.assertEqual(len(exact_cap), rules.MAX_REQUEST_LINES)
        over_cap = requests_for(S1, 1, rules.MAX_REQUEST * rules.MAX_REQUEST_LINES + 1)
        self.assertEqual(len(over_cap), rules.MAX_REQUEST_LINES + 1)
        self.assertEqual(over_cap[-1], "request: ... 1 more requests of up to 65535")
        huge = (1 << 64) - 1
        huge_reqs = requests_for(S1, 0, huge)
        self.assertEqual(len(huge_reqs), rules.MAX_REQUEST_LINES + 1)
        self.assertEqual(huge_reqs[0], "request: session SESSION001 first 0 count 65535")
        self.assertEqual(huge_reqs[-1], "request: ... %d more requests of up to 65535" % (huge // rules.MAX_REQUEST - rules.MAX_REQUEST_LINES))
        code, out, err = run(["-"], text(pkt(S1, 0, 0), pkt(S1, huge, 0)))
        self.assertEqual((code, err), (1, ""))
        self.assertIn("gap-seen-by-heartbeat", out)
        self.assertIn(huge_reqs[-1], out)

    def test_behind_expected_is_a_warning_and_exit_zero(self) -> None:
        packets = [pkt(S1, 1, 2, [b"a", b"b"]), pkt(S1, 1, 1, [b"a"]), pkt(S1, 2, 2, [b"b", b"c"]), pkt(S1, 4, 1, [b"d"])]
        found = analyze_all(packets)
        self.assertEqual([(f.severity, f.code) for f in found], [("warning", "behind-expected"), ("warning", "behind-expected")])
        self.assertIn("not defined by MoldUDP64 V 1.00", found[0].reason)
        self.assertEqual(run(["-"], text(*packets))[0], 0)

    def test_session_change_uses_the_new_session(self) -> None:
        found = analyze_all([pkt(S1, 1, 1, [b"a"]), pkt(S2, 50, 1, [b"b"]), pkt(S2, 51, 1, [b"c"])])
        self.assertEqual([f.code for f in found], ["session-change"])
        self.assertEqual(found[0].line, 2)

    def test_heartbeat_and_end_of_session_sequences(self) -> None:
        base = [pkt(S1, 1, 3, [b"a", b"b", b"c"])]
        self.assertEqual(codes(base + [pkt(S1, 4, 0), pkt(S1, 4, 65535)]), [])
        self.assertEqual(codes(base + [pkt(S1, 9, 0)]), ["gap-seen-by-heartbeat"])
        self.assertEqual(codes(base + [pkt(S1, 9, 65535)]), ["gap-seen-by-heartbeat"])
        found = analyze_all(base + [pkt(S1, 9, 0)])
        self.assertEqual(found[0].requests, ["request: session SESSION001 first 4 count 5"])
        self.assertEqual(codes(base + [pkt(S1, 2, 0)]), ["behind-expected"])
        self.assertEqual(codes([pkt(S1, 5, 0)]), [])

    def test_data_after_end_and_no_end_is_fine(self) -> None:
        self.assertEqual(codes([pkt(S1, 1, 1, [b"a"]), pkt(S1, 2, 65535), pkt(S1, 2, 1, [b"b"])]), ["data-after-end"])
        self.assertEqual(codes([pkt(S1, 1, 1, [b"a"]), pkt(S1, 2, 65535), pkt(S1, 2, 0)]), [])
        self.assertEqual(codes([pkt(S1, 1, 1, [b"a"]), pkt(S1, 2, 65535), pkt(S2, 2, 1, [b"b"])]), ["session-change"])
        self.assertEqual(codes([pkt(S1, 1, 1, [b"a"]), pkt(S1, 2, 1, [b"b"])]), [])

    def test_itch_table_lengths(self) -> None:
        self.assertEqual(len(rules.ITCH_LENGTHS), 23)
        for kind, size in rules.ITCH_LENGTHS.items():
            self.assertEqual(codes([pkt(S1, 1, 1, [msg(kind, size)])], True), [], kind)
            self.assertEqual(codes([pkt(S1, 1, 1, [msg(kind, size + 1)])], True), ["itch-length"], kind)
            self.assertEqual(codes([pkt(S1, 1, 1, [msg(kind, size - 1)])], True), ["itch-length"], kind)

    def test_itch_unknown_type_and_flag_off(self) -> None:
        bad = [pkt(S1, 1, 3, [msg("Z", 12), b"", msg("s", 12)])]
        self.assertEqual(codes(bad, True), ["itch-unknown-type", "itch-unknown-type"])
        self.assertEqual(codes(bad, False), [])
        self.assertEqual(codes([pkt(S1, 1, 1, [bytes([200, 1])])], True), ["itch-unknown-type"])
        broken = pkt(S1, 1, 2, [msg("S", 13)], b"x")
        self.assertEqual(codes([broken], True), ["packet-shape"])

    def test_hex_parsing_and_line_errors(self) -> None:
        packets, problems = parse_packets(("# note" + chr(10) + chr(10) + "  0A 0b  " + chr(10) + "ff").encode("ascii"))
        self.assertEqual([(p.line, p.data) for p in packets], [(3, bytes([10, 11])), (4, bytes([255]))])
        self.assertEqual(problems, [])
        self.assertEqual(parse_packets(b"abc")[1], ["1: odd number of hex digits"])
        self.assertEqual(parse_packets(b"00" + chr(10).encode("ascii") + b"0g")[1], ["2: not a hex digit at position 2"])
        self.assertEqual(parse_packets(bytes([200]))[1], ["1: the file is not ASCII text"])
        self.assertEqual(run(["-"], "00" + chr(10) + "zz" + chr(10) + "abc"), [2, "", "error: -:2: not a hex digit at position 1" + chr(10) + "error: -:3: odd number of hex digits" + chr(10)])

    def test_usage_and_file_errors_exit_two(self) -> None:
        usage = rules.USAGE + chr(10)
        for args in ([], ["--itch"], ["a", "b"], ["--bogus"], [""], ["--itch", "--itch", "-"]):
            self.assertEqual(run(args), [2, "", usage], args)
        self.assertEqual(run(["missing.txt"]), [2, "", "error: missing.txt: cannot read the file" + chr(10)])
        self.assertEqual(run(["-"], bytes(rules.MAX_BYTES + 1))[0], 2)
        self.assertEqual(run(["-"], ""), [0, "packets: 0, messages: 0, findings: 0 errors, 0 warnings" + chr(10), ""])

    def test_samples_outputs_and_exit_codes(self) -> None:
        self.assertEqual(run([sample("clean.txt")]), [0, "packets: 5, messages: 6, findings: 0 errors, 0 warnings" + chr(10), ""])
        self.assertEqual(run(["--itch", sample("clean.txt")])[0], 0)
        code, out, err = run([sample("sequence_problems.txt")])
        self.assertEqual(code, 1)
        self.assertIn("packets: 9, messages: 5, findings: 6 errors, 1 warnings" + chr(10), out)
        code, out, err = run(["--itch", sample("itch_problems.txt")])
        self.assertEqual(code, 1)
        self.assertIn("findings: 2 errors, 0 warnings" + chr(10), out)
        self.assertEqual(run([sample("itch_problems.txt")])[0], 0)
        code, out, err = run([sample("big_gap.txt")])
        self.assertEqual(code, 1)
        self.assertEqual(out.count("  request: "), 4)
        self.assertEqual(run([sample("not_hex.txt")])[0], 2)


if __name__ == "__main__":
    unittest.main()
