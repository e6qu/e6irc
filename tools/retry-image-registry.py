#!/usr/bin/env python3
"""Run a container command with bounded retries for registry throttling."""

import argparse
import os
import re
import signal
import subprocess
import sys
import time


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, required=True, help="Total time budget in seconds")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.timeout < 1 or not args.command:
        parser.error("a positive timeout and a command are required")

    deadline = time.monotonic() + args.timeout
    for delay in (3, 6, 12, 0):
        command = subprocess.Popen(
            args.command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", start_new_session=True,
        )
        try:
            output, _ = command.communicate(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(command.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                output, _ = command.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(command.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    output, _ = command.communicate(timeout=5)
                except subprocess.TimeoutExpired as error:
                    output = (error.stdout or b"").decode(errors="replace")
            print(output, end="", file=sys.stderr)
            print(f"Container command exceeded its {args.timeout}-second budget", file=sys.stderr)
            return 124

        print(output, end="", file=sys.stderr, flush=True)
        throttled = re.search(r"toomanyrequests|429 too many requests", output, re.I)
        if not command.returncode or not throttled or not delay or time.monotonic() + delay >= deadline:
            return command.returncode
        print(f"Image registry rate limit; retrying in {delay}s", file=sys.stderr, flush=True)
        time.sleep(delay)
    raise AssertionError("The last attempt must return its result")


if __name__ == "__main__":
    sys.exit(main())
