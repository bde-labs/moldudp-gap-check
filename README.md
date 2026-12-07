# moldudp-gap-check

Check recorded MoldUDP64 packets for sequence gaps and ITCH message lengths.

[![Checks](https://github.com/bde-labs/moldudp-gap-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/moldudp-gap-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies: zero](https://img.shields.io/badge/dependencies-zero-brightgreen) ![License: MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

Clone the repository to use its synthetic sample, then run from the project directory:

```sh
uvx --from git+https://github.com/bde-labs/moldudp-gap-check moldudp-gap-check samples/clean.txt
pipx install git+https://github.com/bde-labs/moldudp-gap-check
moldudp-gap-check samples/clean.txt
python3 -B -m moldudp_gap_check samples/clean.txt
```

Each command prints:

```text
packets: 5, messages: 6, findings: 0 errors, 0 warnings
```

This reads a text file of recorded MoldUDP64 packets (one packet per line, as hex) and tells you where messages went missing, repeated or switched session, and which re-request would fill each hole. An optional mode also checks that each ITCH message has the length the ITCH 5.0 table gives for its type. It checks a file against the published MoldUDP64 receiver rules and one fixed ITCH length table. It does not decode ITCH fields or rebuild an order book, it is not a feed handler, and a clean result does not mean a recording is complete outside the file. Where the specification is silent, the output says so. It reads files only: it never joins a multicast group, never connects to a feed and needs no market data. All packets in `samples/` are made up for this project. It gives no trading or investment content.

The rules are written in our own words from Nasdaq MoldUDP64 Protocol Specification V 1.00 and Nasdaq TotalView-ITCH 5.0 (the lengths come from the offset and size tables in that specification). No text is copied.

## Use

    python3 -B -m moldudp_gap_check.cli [--itch] PACKET_FILE|-
    bash check

Exit codes: 1 if any finding is an error, 0 if there are none or only warnings, 2 for bad usage or an unusable file (every bad line is printed as `error: FILE:LINE: reason`).

## Input

A text file of at most 1,000,000 bytes, one packet per line as hex digits of either case (spaces and tabs are ignored). Blank lines and lines whose first non-space character is `#` are skipped. Line numbers in the output are file line numbers. pcap files are not read. A packet is a 20-byte header (10-byte session, 8-byte big-endian sequence number, 2-byte big-endian message count) followed by message blocks (2-byte big-endian length, then the message).

## Rules

- `packet-shape`: fewer than 20 bytes, or message blocks that do not end exactly at the end of the packet (a length running past the end, a missing length, or bytes left over). A message of length 0 is valid. Message count 0 (heartbeat) and 65535 (End of Session) are not parsed for blocks. A packet with a bad shape still takes part in sequence checks with its declared count, but its messages are not counted or checked as ITCH.
- The first packet sets the session and the next expected number (its sequence plus its count; a heartbeat or End of Session packet adds nothing). Later, in the same session:
  - sequence above expected: `gap` for a data packet, `gap-seen-by-heartbeat` for a heartbeat or End of Session packet. The output gives the missing range and one `request: session S first N count M` line per Request Packet, split at 65535 messages (at most 5 are listed, then a count of the rest). A heartbeat does not move the expected number.
  - sequence equal to expected: accepted.
  - sequence below expected: `behind-expected`, a warning that says the case is not defined by MoldUDP64 V 1.00. The expected number becomes the larger of the old value and sequence plus count.
  - a different session: `session-change` (the specification says to abort and report). This tool reports it and then uses the new session as the baseline.
  - a data packet after an End of Session packet in the same session: `data-after-end`. A file without an End of Session packet is not an error.
- With `--itch`, the first byte of each message is looked up in a fixed table of 23 ITCH 5.0 message types and lengths (S 12, R 39, H 25, Y 20, L 26, V 35, W 12, K 28, J 35, h 21, A 36, F 40, E 31, C 36, X 23, D 19, U 35, P 44, Q 40, B 19, I 50, N 20, O 48). An unknown first byte is `itch-unknown-type` and a different length is `itch-length`. Messages of length 0 are skipped. Without `--itch` the payload is not looked at.
- Sequence numbers are plain integers and do not wrap. Session bytes outside printable ASCII are shown as `?`.

## Not checked

pcap parsing, UDP or multicast I/O, sending requests, SoupBinTCP, price or order-book decoding, other exchanges' feeds, GLIMPSE snapshot recovery, whether ITCH lengths are fixed for every message of a type, and how Nasdaq's re-request servers behave beyond the specification text.

## Contributing

Report problems in [issues](https://github.com/bde-labs/moldudp-gap-check/issues) and discuss changes in [discussions](https://github.com/bde-labs/moldudp-gap-check/discussions). Run `bash check` before submitting changes.
