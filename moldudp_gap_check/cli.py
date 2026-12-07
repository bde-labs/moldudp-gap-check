import sys
from typing import List, Optional

from . import rules
from .checks import analyze, has_errors, render
from .model import parse_packets, show


def fail(lines: List[str]) -> int:
    sys.stderr.write("".join(x + chr(10) for x in lines))
    return 2


def read(path: str) -> Optional[bytes]:
    try:
        if path == "-":
            return sys.stdin.buffer.read(rules.MAX_BYTES + 1)
        with open(path, "rb") as fh:
            return fh.read(rules.MAX_BYTES + 1)
    except OSError:
        return None


def main(argv: List[str]) -> int:
    itch = False
    rest = list(argv)
    if "--itch" in rest:
        itch = True
        rest.remove("--itch")
    if len(rest) != 1 or rest[0] == "" or (rest[0].startswith("-") and rest[0] != "-") or "--itch" in rest:
        return fail([rules.USAGE])
    path = rest[0]
    blob = read(path)
    if blob is None:
        return fail(["error: %s: cannot read the file" % show(path)])
    if len(blob) > rules.MAX_BYTES:
        return fail(["error: %s: input is too large (limit is %d bytes)" % (show(path), rules.MAX_BYTES)])
    packets, problems = parse_packets(blob)
    if problems:
        return fail(["error: %s:%s" % (show(path), p) for p in problems])
    result = analyze(packets, itch)
    sys.stdout.write(render(result))
    return 1 if has_errors(result.findings) else 0


def main_cli() -> int:
    return main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
