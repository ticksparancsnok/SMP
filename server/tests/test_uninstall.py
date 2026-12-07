# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""uninstall.sh removes its own folder's compose project and nothing else, also with several schools on one
host (tools/new-school.sh) and a .env that `docker compose config` can't read. Run against a fake `docker`
that knows two stacks: the first school's (project "smp", folder smp/) and another's (smp-school-b/)."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

# A fake docker: the objects it knows are in $FAKE_DOCKER_STATE; what it was told to remove goes to
# $FAKE_DOCKER_LOG. It answers `compose config` with $FAKE_COMPOSE_NAME (a failure when it is empty: a
# broken .env), and the list commands with their -q / --format / --filter label=K=V options.
FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, re, sys
args = sys.argv[1:]
state = json.load(open(os.environ["FAKE_DOCKER_STATE"]))
if args[:2] == ["compose", "config"]:
    name = os.environ.get("FAKE_COMPOSE_NAME", "")
    if not name:
        sys.exit("error while interpolating .env")
    print("name: " + name)
    sys.exit(0)
if args[0] in ("rm", "rmi") or args[1:2] == ["rm"]:
    with open(os.environ["FAKE_DOCKER_LOG"], "a") as log:
        log.write(" ".join(args) + "\n")
    sys.exit(0)
kind = {"ps": "containers", "volume": "volumes", "network": "networks", "images": "images"}[args[0]]
filters, fmt, i = [], None, 0
while i < len(args):
    if args[i] == "--filter":
        filters.append((args[i + 1].removeprefix("label=").split("=", 1) + [None])[:2]); i += 1
    elif args[i] == "--format":
        fmt = args[i + 1]; i += 1
    i += 1
for obj in state.get(kind, []):
    if all(k in obj["labels"] if v is None else obj["labels"].get(k) == v for k, v in filters):
        if fmt is None:
            print(obj["id"])
        else:
            out = re.sub(r'\{\{\.Label "([^"]+)"\}\}', lambda m: obj["labels"].get(m.group(1), ""), fmt)
            print(out.replace('{{"\\t"}}', "\t"))
'''


def stack(project: str, folder: Path) -> dict[str, list[dict]]:
    labels = {"com.docker.compose.project": project}
    started = {**labels, "com.docker.compose.project.working_dir": str(folder)}
    return {"containers": [{"id": f"{project}-ctr", "labels": started}],
            "volumes": [{"id": f"{project}-vol", "labels": labels}],
            "networks": [{"id": f"{project}-net", "labels": labels}],
            "images": [{"id": f"{project}-img", "labels": labels}]}


def merged(*stacks: dict[str, list[dict]]) -> dict[str, list[dict]]:
    return {k: [o for s in stacks for o in s.get(k, [])] for k in ("containers", "volumes", "networks", "images")}


@pytest.fixture
def host(tmp_path):
    root = tmp_path.resolve()
    first, other = root / "smp", root / "smp-school-b"
    for d in (first, other):
        d.mkdir()
        (d / "docker-compose.yml").write_text("services: {}\n")
        shutil.copy(ROOT / "uninstall.sh", d / "uninstall.sh")
    bin_dir = root / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text(FAKE_DOCKER)
    (bin_dir / "docker").chmod(0o755)
    return root, first, other


def uninstall(root: Path, folder: Path, state: dict, compose_name: str = "", answer: str = "DELETE"):
    (root / "state.json").write_text(json.dumps(state))
    log = root / "removed.log"
    log.unlink(missing_ok=True)
    env = {"PATH": f"{root / 'bin'}:/usr/bin:/bin", "FAKE_DOCKER_STATE": str(root / "state.json"),
           "FAKE_DOCKER_LOG": str(log), "FAKE_COMPOSE_NAME": compose_name}
    r = subprocess.run(["bash", str(folder / "uninstall.sh")], input=answer + "\n", env=env,
                       capture_output=True, text=True, timeout=30)
    return r, (log.read_text().split() if log.exists() else [])


def test_a_broken_env_removes_this_folders_stack_not_the_first_schools(host):
    root, first, other = host
    r, removed = uninstall(root, other, merged(stack("smp", first), stack("smp-school-b", other)))
    assert r.returncode == 0, r.stderr
    assert '"smp-school-b"' in r.stdout
    assert {x for x in removed if x.startswith("smp")} == {"smp-school-b-ctr", "smp-school-b-vol", "smp-school-b-net", "smp-school-b-img"}


def test_a_broken_env_without_containers_falls_back_to_the_folder_name(host):
    root, first, other = host
    state = merged(stack("smp", first), stack("smp-school-b", other))
    state["containers"] = []  # stopped and removed already: only volumes, networks and images are left
    r, removed = uninstall(root, other, state)
    assert r.returncode == 0, r.stderr
    assert "smp-vol" not in removed and "smp-school-b-vol" in removed


def test_a_project_name_of_another_folder_is_refused(host):
    root, first, other = host
    r, removed = uninstall(root, other, merged(stack("smp", first)), compose_name="smp")  # e.g. a copied .env
    assert r.returncode == 1 and "belongs to another folder" in r.stderr
    assert removed == []


def test_the_first_school_uninstalls_as_before(host):
    root, first, other = host
    r, removed = uninstall(root, first, merged(stack("smp", first), stack("smp-school-b", other)), compose_name="smp")
    assert r.returncode == 0, r.stderr
    assert {x for x in removed if x.startswith("smp")} == {"smp-ctr", "smp-vol", "smp-net", "smp-img"}


def test_nothing_is_removed_without_delete(host):
    root, first, other = host
    r, removed = uninstall(root, first, merged(stack("smp", first)), compose_name="smp", answer="no")
    assert r.returncode == 1 and removed == []


def test_a_folder_reached_through_a_symlink_is_its_own(host):
    # Compose records the folder as the shell named it: here the link, while the script resolves it.
    root, first, other = host
    link = root / "current"
    link.symlink_to(first)
    state = merged(stack("smp", link), stack("smp-school-b", other))
    r, removed = uninstall(root, link, state)
    assert r.returncode == 0, r.stderr
    assert "smp-ctr" in removed and "smp-vol" in removed and not any("school-b" in x for x in removed)
