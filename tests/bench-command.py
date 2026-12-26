"""Measure repeated Linux CLI runs, with JSON on stdout."""

import argparse
import json

from bench_utils import measure


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=7)
    parser.add_argument("--warmups", type=int, default=0)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.iterations < 1 or args.warmups < 0 or not args.command:
        parser.error("provide a positive iteration count, nonnegative warmups and a command")
    stats = measure({"command": args.command}, args.iterations, args.warmups)
    print(json.dumps(stats["command"]))


if __name__ == "__main__":
    main()
