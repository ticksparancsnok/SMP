# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The Versions page: what runs here and the newest GitHub release (see core/release_check.py). A status page only."""

from fastapi import APIRouter, Depends

from smp.core import release_check
from smp.core.context import Ctx, require

router = APIRouter(tags=["versions"])


@router.get("/versions", response_model=release_check.VersionsOut)
async def versions(ctx: Ctx = Depends(require("core.settings.read"))):  # ruff: ignore[unused-function-argument]
    """The versions of this install and the newer release GitHub offers, if any (administrators)."""
    return await release_check.check()
