# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

"""The watcher that announces feature switches made by another process (`smp modules`)."""

from smp.core import db, features
from smp.core.events import Event
from smp.core.models import Organization
from smp.core.orgs import set_feature
from tests.test_modules_toggle import FEATURES, toggle  # noqa: F401 - the autouse fixture of that file is not needed here


class Bus:
    def __init__(self) -> None:
        self.events: list[Event] = []

    def subscribe(self, pattern, handler) -> None: ...

    async def publish(self, event) -> None:
        self.events.append(event)


async def cli_switch(registry, org_id, feature: str, enabled: bool) -> None:
    """What `smp modules` does: write the column, publish nothing."""
    async with db.sessionmaker()() as s:
        org = await s.get(Organization, org_id)
        assert org is not None
        set_feature(registry, org, feature, enabled)
        await s.commit()


async def test_scan_announces_a_switch_from_another_process_once(app, org):
    registry, bus = app.state.registry, Bus()
    assert await features.scan(registry, bus, first=True) == 0  # the first pass only records
    assert bus.events == []

    await cli_switch(registry, org.id, "shortlinks", False)
    assert await features.scan(registry, bus) == 1
    (ev,) = bus.events
    assert ev.subject == "core.modules.changed" and ev.org_id == org.id
    assert ev.payload == {"org_id": str(org.id), "feature": "shortlinks"}

    assert await features.scan(registry, bus) == 0  # seen now
    await cli_switch(registry, org.id, "shortlinks", True)
    assert await features.scan(registry, bus) == 1


async def test_scan_skips_a_switch_the_web_route_announced(app, org):
    registry, bus = app.state.registry, Bus()
    await features.scan(registry, bus, first=True)
    await cli_switch(registry, org.id, "shortlinks", False)
    features.note_switch(org.id, "shortlinks", False)  # what platform.py does for its own switch
    assert await features.scan(registry, bus) == 0


async def test_scan_during_the_web_routes_own_announcement_stays_quiet(app, org, admin):
    registry, watcher_bus, sent = app.state.registry, Bus(), []
    await features.scan(registry, watcher_bus, first=True)
    real_publish = app.state.bus.publish

    async def publish(event):  # the commit is done, the route is still announcing: a watcher pass runs now
        sent.append(await features.scan(registry, watcher_bus))
        await real_publish(event)

    app.state.bus.publish = publish
    try:
        assert (await toggle(admin, "shortlinks", False)).status_code == 200
    finally:
        app.state.bus.publish = real_publish
    assert sent and sent[0] == 0 and watcher_bus.events == []
    assert await features.scan(registry, watcher_bus) == 0
