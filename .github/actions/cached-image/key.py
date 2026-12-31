# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
"""Prints the cache key of a docker image: a hash of everything it is built from.

Hashed: the Dockerfile, the context files it copies (as BuildKit sees them, after .dockerignore:
name, type, permissions, link target, content; not the times), the build arguments, the target,
the platform, the digest of every base image named without one, and this folder's files.

    python3 key.py TAG CONTEXT [--file F] [--target T] [--build-arg NAME=VALUE]...
"""

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


def instructions(text: str) -> list[str]:
    """The Dockerfile's instructions, one string each: comments dropped, continued lines joined."""
    lines: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
        else:
            lines.append(pending + line)
            pending = ""
    return lines + ([pending] if pending else [])


def up_to_target(text: str, target: str) -> str:
    """The Dockerfile up to the end of the stage `target`: later stages do not go into it."""
    stages = list(re.finditer(r"(?im)^[ \t]*FROM[ \t]+.*$", text))
    for stage, following in zip(stages, [*stages[1:], None], strict=True):
        if re.search(rf"(?i)\sAS\s+{re.escape(target)}\s*$", stage.group()):
            return text[:following.start()] if following else text
    sys.exit(f"cached-image: the Dockerfile has no stage '{target}'")


def analyse(text: str) -> tuple[list[list[str]] | None, list[str]]:
    """(the sources of each COPY/ADD from the context, the images it starts or copies from).

    The first is None when this simple reading cannot be sure what the build reads from the
    context (variables, heredocs, mounts, URLs, ONBUILD, another escape character): the whole
    context is hashed then.
    """
    copies: list[list[str]] = []
    images: list[str] = []
    stages: set[str] = set()
    sure = "<<" not in text and not re.search(r"(?im)^\s*#\s*escape\s*=", text)
    for line in instructions(text):
        word, _, rest = line.partition(" ")
        word, rest = word.upper(), rest.strip()
        flags = []
        while rest.startswith("--"):
            flag, _, rest = rest.partition(" ")
            flags.append(flag)
            rest = rest.strip()
        source = next((f[len("--from="):] for f in flags if f.startswith("--from=")), None)
        if word == "FROM":
            parts = rest.split()
            if parts[0].lower() not in stages and parts[0] != "scratch":
                images.append(parts[0])
            if len(parts) == 3:
                stages.add(parts[2].lower())
        elif word == "RUN" and any(f.startswith("--mount") for f in flags):
            sure = False
            images += re.findall(r"[=,]from=([^,\s]+)", " ".join(flags))
        elif word == "ONBUILD":
            sure = False
        elif word in ("COPY", "ADD"):
            if source is not None:
                if source.lower() not in stages and not source.isdigit():
                    images.append(source)
                continue
            try:
                args = json.loads(rest) if rest.startswith("[") else shlex.split(rest)
            except ValueError:
                sure = False
                continue
            sources = args[:-1]
            if not sources or any("$" in s or "://" in s or s.startswith("git@") for s in sources):
                sure = False
            copies.append(sources)
    return (copies if sure else None), [i for i in images if i.lower() not in stages]


def context_entries(context: str, dockerfile: Path, copies: list[list[str]] | None) -> list[str]:
    """One line per file the build gets. BuildKit itself applies .dockerignore and the patterns:
    a probe image that only copies the same sources is built and exported as a tar."""
    if copies is None:
        probe = "FROM scratch\nCOPY . /all/\n"
    else:
        probe = "FROM scratch\n" + "".join(
            f"COPY {json.dumps([*sources, f'/{number}/'])}\n" for number, sources in enumerate(copies))
        if not copies:
            return []  # nothing is read from the context
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "probe").write_text(probe)
        own_ignore = Path(f"{dockerfile}.dockerignore")  # takes the place of the context's .dockerignore
        if own_ignore.exists():
            shutil.copyfile(own_ignore, Path(tmp) / "probe.dockerignore")
        archive = Path(tmp) / "context.tar"
        subprocess.run(  # noqa: S603  # a fixed command without a shell; its arguments come from this repository's Dockerfiles
            ["docker", "build", "--quiet", "--file", str(Path(tmp) / "probe"),  # noqa: S607  # the runner's docker
             "--output", f"type=tar,dest={archive}", context],
            check=True, stdout=sys.stderr, env={**os.environ, "DOCKER_BUILDKIT": "1"})
        entries = []
        with tarfile.open(archive) as tar:
            for member in tar:
                content = ""
                if member.isfile():
                    data = tar.extractfile(member)
                    assert data is not None
                    content = hashlib.file_digest(data, "sha256").hexdigest()
                entries.append(json.dumps(
                    [member.name, member.type.decode(), member.mode, member.linkname, content]))
    return sorted(entries)


def image_digest(image: str) -> str:
    """The digest a base image named by tag points at now."""
    if "$" in image:
        sys.exit(f"cached-image: cannot tell which base image '{image}' is: name it without variables")
    if "@sha256:" in image:
        return image
    done = subprocess.run(  # noqa: S603  # a fixed command without a shell; its arguments come from this repository's Dockerfiles
        ["docker", "buildx", "imagetools", "inspect", image, "--format", "{{.Manifest.Digest}}"],  # noqa: S607  # the runner's docker
        check=True, capture_output=True, text=True)
    return f"{image}@{done.stdout.strip()}"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    parser.add_argument("context")
    parser.add_argument("--file", default="")
    parser.add_argument("--target", default="")
    parser.add_argument("--build-arg", action="append", default=[])
    args = parser.parse_args()
    dockerfile = Path(args.file or Path(args.context) / "Dockerfile")
    for arg in args.build_arg:
        if "=" not in arg:
            sys.exit(f"cached-image: build argument '{arg}' needs the form NAME=VALUE")

    text = dockerfile.read_text()
    if args.target:
        text = up_to_target(text, args.target)
    copies, images = analyse(text)
    ignore = next((p for p in (Path(f"{dockerfile}.dockerignore"), Path(args.context) / ".dockerignore")
                   if p.exists()), None)
    inputs = {
        "tag": args.tag,
        "target": args.target,
        "build-args": sorted(args.build_arg),
        "platform": platform.machine(),
        "dockerfile": text,
        "dockerignore": ignore.read_text() if ignore else "",
        "images": sorted(image_digest(i) for i in images),
        "context": context_entries(args.context, dockerfile, copies),
        "action": {p.name: p.read_text() for p in sorted(Path(__file__).parent.iterdir())
                   if p.suffix in (".py", ".sh", ".yml")},
    }
    digest = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
    name = re.sub(r"[^A-Za-z0-9_.-]", "-", args.tag)
    print(f"cached-image-{name}-{digest}")


if __name__ == "__main__":
    main()
