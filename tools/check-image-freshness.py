#!/usr/bin/env python3
"""Every pinned image is current with Docker Hub, past a 24-hour quarantine.

Docker Hub copies on mirror.gcr.io use an explicit tag and digest.
This check compares each pin with Docker Hub's tag API and the mirror's manifest:

  ok     the pin is the digest Docker Hub serves for its tag, and the mirror
         serves that digest too;
  HELD   Docker Hub moved the tag, or published a newer release with the same
         variant and major version (`1.98.2-bookworm` after
         `1.98.1-bookworm`), less than 24 hours ago;
  DRIFT  that newer digest or release is at least 24 hours old, or the mirror
         serves another digest for the tag than the pin. Fails.

The networked `image-freshness` workflow runs this check on every pull
request, every push to main, and daily.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WAIT = dt.timedelta(hours=24)
PIN = re.compile(
    r"mirror\.gcr\.io/([a-z0-9._/-]+):([A-Za-z0-9._-]+)@(sha256:[0-9a-f]{64})"
)
VERSION = re.compile(r"(v?)(\d+(?:\.\d+)*)(-[A-Za-z0-9._-]+)?")
MANIFEST_TYPES = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)

# Not scanned: the guards' contract tests, whose pins are fixtures that are
# never pulled (an invented digest, a `rust:1.0.0` the release-toolchain test
# must refuse).
EXCLUDED = ("tools/test-check-",)


def timestamp(value: str) -> dt.datetime:
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def pins(files: list[tuple[str, str]]) -> dict[tuple[str, str, str], set[str]]:
    """(Docker Hub repository, tag, digest) -> files pinning it."""
    found: dict[tuple[str, str, str], set[str]] = {}
    for name, text in files:
        for pin in PIN.findall(text):
            found.setdefault(pin, set()).add(name)
    return found


def newer_releases(tag: str, candidates: list[tuple[str, dt.datetime]]) -> list[tuple[str, dt.datetime]]:
    """The candidate tags that are newer releases of `tag`'s major version with
    the same variant, newest first. A tag that is not a version (`alpine`,
    `buildx-stable-1`) has none."""
    match = VERSION.fullmatch(tag)
    if not match:
        return []
    prefix, numbers, variant = match[1], tuple(map(int, match[2].split("."))), match[3] or ""
    newer = []
    for name, pushed in candidates:
        other = VERSION.fullmatch(name)
        if not other or other[1] != prefix or (other[3] or "") != variant:
            continue
        version = tuple(map(int, other[2].split(".")))
        if len(version) == len(numbers) and version[0] == numbers[0] and version > numbers:
            newer.append((version, name, pushed))
    return [(name, pushed) for _, name, pushed in sorted(newer, reverse=True)]


def verdict(
    pinned: str,
    hub_digest: str,
    hub_pushed: dt.datetime,
    mirror_digest: str,
    newer: list[tuple[str, dt.datetime]],
    now: dt.datetime,
) -> tuple[str, list[str]]:
    drift: list[str] = []
    held: list[str] = []
    if hub_digest != pinned:
        note = f"Docker Hub has served {hub_digest} for the tag since {hub_pushed.isoformat()}"
        (drift if now - hub_pushed >= WAIT else held).append(note)
    elif mirror_digest != pinned:
        drift.append(f"the mirror serves {mirror_digest} for the tag, not the pinned digest")
    eligible = [(name, pushed) for name, pushed in newer if now - pushed >= WAIT]
    if eligible:
        drift.append(f"newer release {eligible[0][0]} has been on Docker Hub since {eligible[0][1].isoformat()}")
    elif newer:
        held.append(f"newer release {newer[0][0]} is inside the 24-hour quarantine")
    if drift:
        return "DRIFT", drift
    if held:
        return "HELD", held
    return "ok", []


# A registry that answers 429 says when to come back (Retry-After); the shared
# runners' addresses are also used by other jobs, so honour it a few times and
# say so, then give up loudly.
ATTEMPTS = 3


def request(url: str, headers: dict[str, str] | None = None, method: str = "GET"):
    for attempt in range(1, ATTEMPTS + 1):
        req = urllib.request.Request(url, method=method, headers={"User-Agent": "e6irc-image-freshness", **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=20) as response:
                return response.headers, response.read()
        except urllib.error.HTTPError as error:
            if error.code != 429 or attempt == ATTEMPTS:
                raise OSError(f"{method} {url}: HTTP {error.code}") from error
            after = error.headers.get("Retry-After", "")
            wait = int(after) if after.isdigit() else 5 * attempt
            print(f"note: {method} {url} answered 429; retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise AssertionError("unreachable")


def mirror_digest(repository: str, tag: str) -> str:
    reply, _ = request(
        f"https://mirror.gcr.io/v2/{repository}/manifests/{tag}",
        {"Accept": MANIFEST_TYPES},
        "HEAD",
    )
    digest = reply["Docker-Content-Digest"]
    if not digest:
        raise ValueError(f"mirror.gcr.io returned no digest for {repository}:{tag}")
    return digest


def hub_tag(hub: str, tag: str) -> tuple[str, dt.datetime]:
    _, body = request(f"https://hub.docker.com/v2/repositories/{hub}/tags/{urllib.parse.quote(tag, safe='')}")
    data = json.loads(body)
    return data["digest"], timestamp(data["tag_last_pushed"])


def hub_releases(hub: str, tag: str) -> list[tuple[str, dt.datetime]]:
    match = VERSION.fullmatch(tag)
    if not match:
        return []
    major = urllib.parse.quote(match[1] + match[2].split(".")[0] + ".", safe="")
    _, body = request(
        f"https://hub.docker.com/v2/repositories/{hub}/tags?page_size=100&ordering=last_updated&name={major}"
    )
    return [
        (row["name"], timestamp(row["tag_last_pushed"]))
        for row in json.loads(body)["results"]
        if row.get("tag_last_pushed")
    ]


def scanned_files(root: Path) -> list[tuple[str, str]]:
    names = subprocess.run(["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True).stdout.split(b"\0")
    files = []
    for raw in names:
        name = raw.decode()
        if not name or name.endswith(".md") or name.startswith(EXCLUDED):
            continue
        try:
            files.append((name, (root / name).read_text(encoding="utf-8")))
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
    return files


def main() -> None:
    now = dt.datetime.now(dt.timezone.utc)
    found = pins(scanned_files(ROOT))
    if not found:
        sys.exit("image-freshness check: found no pinned image, so it checked nothing")
    failed = 0
    for (repository, tag, digest), where in sorted(found.items()):
        label = f"mirror.gcr.io/{repository}:{tag} ({', '.join(sorted(where))})"
        try:
            hub_digest, hub_pushed = hub_tag(repository, tag)
            mirror = mirror_digest(repository, tag)
            newer = newer_releases(tag, hub_releases(repository, tag))
            state, notes = verdict(digest, hub_digest, hub_pushed, mirror, newer, now)
        except (OSError, ValueError, KeyError) as error:
            print(f"ERROR  {label}: could not be checked: {error}", file=sys.stderr)
            failed += 1
            continue
        print(f"{state:<6} {label}" + "".join(f"\n         {note}" for note in notes))
        failed += state == "DRIFT"
    if failed:
        sys.exit(
            f"image-freshness check FAILED: {failed} pin(s) behind Docker Hub or not checkable. Bump each to the "
            "digest Docker Hub serves once the mirror serves the same one (docker buildx imagetools inspect)."
        )
    print(f"image-freshness check: {len(found)} pinned images are current or held")


if __name__ == "__main__":
    main()
