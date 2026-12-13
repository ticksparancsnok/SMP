# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# ruff: noqa: F811  (the imported `dc` fixture is asked for by name, as in test_domainjoin_leave)
"""The computer account of a device that is deleted after its PC left the domain cleanly (its mapping carries `left`,
noted when the device is removed: test_domainjoin_uninstall) is deleted at once; one of a PC that did not leave is
disabled and purged after the retention (test_directory)."""

from tests.test_directory import COMPUTERS, Sim, add_account, dc, pc, school  # noqa: F401


def test_a_deleted_device_whose_pc_left_the_domain_loses_its_account_at_once(dc):
    snap = school()
    lab1 = next(r for r in snap.rooms if r.name == "Lab 1")
    sim = Sim(dc, snap)
    sim.clean()
    dev, other = pc("PC-01", lab1), pc("PC-02", lab1)
    sim.snap.computers = [dev, other]
    dn = add_account(dc, "PC-01", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    other_dn = add_account(dc, "PC-02", f"OU=Lab 1,OU=Main,{COMPUTERS}")
    sim.clean()
    sim.entry("computer", dev.device_id).data["left"] = True  # PC-01 left the domain (device_removing noted it)

    sim.snap.computers = [other]  # both devices are deleted in SMP, PC-02's PC never left
    out = sim.clean()
    assert not dc.has(dn) and not dc.has(f"CN=PC-01,OU=Unassigned,{COMPUTERS}")  # gone, not disabled and kept
    assert dc.has(other_dn)
    assert ("computer", str(dev.device_id)) not in sim.mapping
    assert [(a.action, a.target_id) for a in out.audits] == [("directory.computer.purge", str(dev.device_id))]
    assert sim.run().total_writes == 0

    sim.snap.computers = []
    sim.clean()
    assert dc.has(f"CN=PC-02,OU=Unassigned,{COMPUTERS}") and sim.entry("computer", other.device_id).state == "deleted"  # as before
