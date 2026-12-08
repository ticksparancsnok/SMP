# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""WEBUI/openapi.json is the server's API as `smp openapi` writes it (no database needed here).

The web UI's TypeScript types (WEBUI/src/api/schema.d.ts) are generated from that file, and the
Web UI workflow checks that they match it; this checks that the file matches the server."""

import json
from pathlib import Path

from smp.main import create_app
from smp.modules import build_registry

OPENAPI_JSON = Path(__file__).resolve().parents[2] / "WEBUI" / "openapi.json"


def _without_version(schema: dict) -> dict:
    # info.version is [server] of Version.toml: it changes with every revision letter and is not in
    # the generated types, so a version bump alone doesn't need a new openapi.json
    return {**schema, "info": {k: v for k, v in schema["info"].items() if k != "version"}}


def test_webui_openapi_json_matches_the_server():
    # every module, as `smp openapi` gives with SMP_ENABLED_MODULES unset
    server = create_app(registry=build_registry(None)).openapi()
    committed = json.loads(OPENAPI_JSON.read_text(encoding="utf-8"))
    assert _without_version(committed) == _without_version(server), (
        "WEBUI/openapi.json is out of date: run `smp openapi -o ../WEBUI/openapi.json` in server/, "
        "then `npm run gen:api` in WEBUI/, and commit both files"
    )
