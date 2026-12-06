from typing import Dict

MAX_BYTES = 1000000
USAGE = "error: expected [--itch] PACKET_FILE|-"
HEADER_LEN = 20
HEARTBEAT = 0
END_OF_SESSION = 65535
MAX_REQUEST = 65535
MAX_REQUEST_LINES = 5
HEX_DIGITS = "0123456789abcdefABCDEF"

SRC_SPEC = "Nasdaq MoldUDP64 V 1.00"
SRC_ITCH = "Nasdaq TotalView-ITCH 5.0"
BEHIND_TEXT = "sequence is below the expected number; this case is not defined by MoldUDP64 V 1.00"
NOTE = "note: checked against the published MoldUDP64 receiver rules and one fixed ITCH length table; this is not a feed handler and a clean result does not mean a recording is complete outside the file"

ITCH_LENGTHS: Dict[str, int] = {
    "S": 12, "R": 39, "H": 25, "Y": 20, "L": 26, "V": 35, "W": 12, "K": 28,
    "J": 35, "h": 21, "A": 36, "F": 40, "E": 31, "C": 36, "X": 23, "D": 19,
    "U": 35, "P": 44, "Q": 40, "B": 19, "I": 50, "N": 20, "O": 48,
}
