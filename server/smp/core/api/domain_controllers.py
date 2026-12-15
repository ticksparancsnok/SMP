# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The Domain controllers page: the Samba DCs, their FSMO roles and replication (see core/dc_status.py)."""

from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool

from smp.core import dc_status
from smp.core.context import Ctx, require
from smp.core.db import utcnow
from smp.core.orgs import require_school

router = APIRouter(tags=["domain-controllers"])


@router.get("/domain-controllers", response_model=dc_status.DcStatusOut)
async def domain_controllers(ctx: Ctx = Depends(require("core.settings.read"))):
    """What the primary DC last reported (empty lists with mode "external" or "none")."""
    school = await require_school(ctx.db)
    return await run_in_threadpool(dc_status.status_of, school, utcnow())
