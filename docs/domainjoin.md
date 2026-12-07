# The domain join (`domainjoin` module)

Phase 9 of `docs/plans/domain-tunnel-roadmap.md` (decisions P9-1 to P9-4). Code: `server/smp/modules/domainjoin/` (server), `agent/smp-agent/src/capabilities/domain/` and `src/platform/win/domain.rs` (the PC; `agent/README.md`, "Domain join"). The domain controller's side (the file queue, `samba-dc/dc-jobs.py`) is in `docs/domain-controller.md`; where the computer accounts live afterwards is in `docs/directory.md`.

## What it does

An approved PC joins the school's Windows domain **by itself**: nobody runs `djoin`, types a domain admin password or touches the PC. Nothing happens unless the school has a domain (`SMP_AD_DOMAIN`, the DC is ready), the `domainjoin` module is on and a **Domain join policy** is assigned. A joined PC also needs the **Agent DNS** policy: the agent's resolver is what sends the domain's names to the DC (the school's DNS, the SMP sinkhole, does not know them), and without it no domain user can log on ("Troubleshooting"). SMP does not check this yet; assign both policies to the same targets.

Step by step:

1. **Policy.** Under Policies, create a policy of the type "Domain join" (`enabled`, and the nightly restart time) and assign it to the school, a building, a room or one computer. The most specific assignment wins (the usual rule, priority first); assigned once to the school, every approved PC joins after its agent is installed. Clear `enabled` in a more specific assignment to keep a room or a PC out of the domain. A PC with no Domain join assignment is never joined.
2. **Name check (P9-3).** The PC's name must be a NetBIOS name: 1 to 15 characters, letters, digits and hyphens, no hyphen at either end, not only digits. Otherwise the state is "Rename the PC" and nothing is asked of the DC. **SMP never renames a PC.**
3. **Computer account.** The server asks the domain controller, through the file queue (volume `dcjobs-tmpfs`, in memory), for the PC's computer account **in its room's OU** (`OU=Computers,OU=SMP,<building>,<room>`; the directory module creates missing OUs) and an offline-join file. The DC runs `net offlinejoin provision` as `smp-sync`, whose rights stop at `OU=SMP`. The result is kept **encrypted** in the database until the PC has used it.
4. **The PC fetches it.** The agent sees the `domainjoin` section of its config (`blob: true`) and fetches the file once over its signed channel (`POST /api/v1/domainjoin/agent/blob`). A PC without a valid signature, or one the policy does not apply to, gets nothing.
5. **Joins in memory.** The agent applies the file with `NetRequestOfflineDomainJoin` to the running Windows. The file holds the machine account's password, so it is **never written to disk or logged**, and the buffers are overwritten afterwards.
6. **Network wait at logon.** The agent sets `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon\SyncForegroundPolicy` = 1 ("always wait for the network at computer startup and logon"). Without it a group change made in SMP applies at the logon after the next one.
7. **Restart (P9-2).** See "When the PC restarts".
8. **Report.** Every change of state is reported (`POST /api/v1/domainjoin/agent/report`); the server deletes the stored file as soon as the PC has joined, and the Devices page shows the state. After the restart Windows says it is in the domain: "In the domain".

A student can then log on with a domain account over both routes (LAN and the tunnel; the exit test of Phase 9).

## The states on the Devices page

With the module on, the Status column of Devices shows a second badge for every approved PC the policy applies to (hover for details; failed and waiting states show the reason on a line below). PCs the policy does not apply to show nothing.

| Badge | Meaning | What to do |
|---|---|---|
| Waiting for the domain controller | The join is queued; the DC has not answered yet. A DC that is down or slow keeps it here, with the reason and the next try under it. Also shown for a PC whose agent is too old to join (below) | Nothing: it is retried (after 1, 5 and 30 minutes, then hourly). If it stays: "Troubleshooting" |
| Creating the computer account | The DC is making the account and the file (a few seconds) | Nothing |
| Waiting for the PC to pick up the join | The file is ready; the PC has not fetched or used it yet (it is off, or the agent is not connected) | Switch the PC on. After 24 hours unused the file is thrown away and made again |
| Joined, waiting for a restart | It joined; Windows must restart once, and someone is working on it | Nothing: it restarts by the rules below. Restart it by hand to hurry up |
| In the domain | Done | |
| Leaving the domain | The PC was told to leave (Domain switched off, or the device is being retired) and has not confirmed yet | Nothing |
| Left, waiting for a restart | It unjoined; Windows must restart once (rules below) | Nothing, or restart it by hand |
| Left the domain | The PC is in the workgroup `WORKGROUP`; its computer account is kept | |
| Leaving failed | The unjoin failed on the PC; the reason is shown and the agent retries with growing pauses | Read the reason; nothing else to do unless it stays |
| Windows Home can't join a domain | Windows Home has no domain support | Install Pro or Education on the PC, then **Retry join** |
| Rename the PC (max. 15 characters: letters, digits, hyphens) | The name does not pass the check | Rename the PC in Windows (the new name also needs a restart), then **Retry join** (or wait: a changed name is noticed) |
| Name taken | Another PC in SMP already has a domain account with this name, or the DC has an account under it that was not made for this PC (a retired or deleted device's, or one made by hand). The name stays with that account, so a PC can't take over another's account by renaming itself ("One PC per account") | If the other PC is gone (this one replaces it, or it was reimaged and joined SMP as a new device): **retire** the old device (**Force retire** if it no longer works), then **Retry join** here. If no device in SMP has the account: delete it on the DC (`docker compose exec samba-dc samba-tool computer delete <NAME>`), then **Retry join**. Otherwise rename this PC |
| In another domain | The PC is already in a domain other than the school's; the agent leaves it alone | Take it out of that domain on the PC (or reinstall), then **Retry join** |
| Domain trust broken | The PC's secure channel with the domain is rejected (the account's password no longer matches, or the account is gone). **Detection only**: repair comes later (P9-4) | Until then re-join by hand, or remove the computer's account and the device, and approve it again |
| Join failed | The DC could not make the account, or the PC could not use the file; the reason is shown (English, from the server or the agent) | Read the reason ("Troubleshooting"); the failed step is retried by itself; **Retry join** retries at once |

"Not started yet" is shown only in the rare case that the policy applies and nothing has been decided yet.

**Retry join** (button in the PC's row) starts over: it clears the failure and the waiting time, drops any old file and asks the DC again (the existing account is reused, with a new machine password). It exists for the states Waiting for the domain controller, Waiting for the PC, Join failed, Rename the PC, Windows Home and In another domain, and needs the permission `domainjoin.manage` for the PC's room (building level, **default role: manager**: a manager retries the PCs of their own buildings only; the roles above it, all of them). After "Name taken", a retry by someone who may also manage the retired device that had the account hands that account over to this PC (the audit entry says `takes_over`). It is refused (409) where the policy is not on for the PC (`domainjoin.not_enabled`) or the state has nothing to retry (`domainjoin.not_retryable`: joined, creating the account, waiting for a restart, broken trust). Retrying is audited (`domainjoin.retry`) like the other steps (`domainjoin.delivered`, `.joined`, `.failed`, ...); the entries carry the PC's building, so a manager sees those of their own.

Who sees the state: whoever may see the PC in the Devices list (`core.devices.read`, scoped as there).

## When the PC restarts

A restart is the only way Windows finishes a join. The agent never interrupts someone:

- **Nobody logged on** (no user session, at the console or remote): it restarts **at once** (30 seconds' warning, not forced).
- **Someone logged on:** it waits for the **nightly time** (policy field `nightly_reboot`, default `02:00`, PC's local time; the window lasts 2 hours, also past midnight), and **only then if every session is locked** (Windows reports no input for 10 minutes) **or disconnected for 15 minutes**. A session where someone is working: never.
- Until it restarts, the state is "Joined, waiting for a restart"; the wait survives an agent restart (`domainjoin.json` in the agent's state folder).
- A restart is asked for **once per join**, and only after the join succeeded; no new join within 30 minutes of the last one; a PC whose sessions cannot be read is not restarted. A restart that was asked for but did not happen (cancelled, or blocked by an application with unsaved work) is **not asked for again**: restart the PC by hand.

## Leaving the domain

The reverse of a join. There is one mechanism and two triggers (design: `docs/plans/modules-toggle.md`, section 4):

- **The unit switches Domain off** (Modules page, `docs/architecture.md`, "Per-unit feature switches"): every PC of the unit that SMP joined leaves, and SMP joins no PC while it is off.
- **A device is retired** (`POST /devices/{id}/retire`, Devices page): the device **stays active** until its PC has left, and is retired when the PC reports `left`. A PC that was never joined is retired at once. **Force retire** (`?force=true`) retires without waiting.

**On the server** the row goes `leaving` and the PC's config carries the `domainjoin` section `{"enabled": true, "domain", "netbios", "state", "blob": false, "leave": true, "reboot": {"nightly"}}`: no blob, and it does not wait for the DC or the policy (the unjoin is local-only). The PC reports `left_pending_reboot`, then `left` after the restart, or `leave_failed` with the error. A row that never joined (requested, provisioning, ready, failed, wrong name, Windows Home, other domain) goes straight to `left` and a waiting blob is dropped. The report endpoint (`POST /api/v1/domainjoin/agent/report`) and the read-only status list (`GET /api/v1/domainjoin/status`, which the Devices page shows) are **reachable while Domain is off** (`always_open`; every other `domainjoin` route answers 404 `module.disabled`), and a PC that has to leave is heard whatever it reports: a stale `joined` is turned back into `leaving`.

**On the PC** (`leave: true`; capability marker `domain_leave` in the heartbeat's `capabilities`): the agent calls `NetUnjoinDomain` **without credentials and without deleting the account**, so it works without reaching the DC, and the PC goes to the workgroup `WORKGROUP`. A PC in a workgroup answers `left` at once; one in **another** domain is left alone (`joined_other_domain`). A join that still waits for its own restart finishes first (two restarts, never a surprise membership). Failures back off like joins (1, 2, 4, ... 30 minutes).

**Old agents.** An agent without `domain_leave` ignores `leave` and **stays joined**. The Devices status (`GET /api/v1/domainjoin/status`) marks it `leave_unsupported` ("agent too old to leave"), and the Domain switch's dry run counts such PCs in `details.domain.too_old`. Update the agent, or force-retire the PC.

**Restart.** Exactly as after a join ("When the PC restarts"): nobody logged on restarts it at once, otherwise the nightly slot and only a locked or disconnected session; the message says it finishes leaving the domain. **There is no timeout**: a PC in use leaves that night.

**Rejoin.** If the leave is no longer wanted (Domain switched on again, `POST /devices/{id}/cancel-retire` or `/reactivate`), a row that is `left` or `left_pending_reboot` becomes `requested` again with **account reuse**: the normal provision, blob, join and restart follow (the Domain join policy still decides which PCs). A row still `leaving` or `leave_failed` never unjoined, so it goes back to `joined` and is **not** provisioned again (that would reset the machine password of an account in use).

**Availability.** The Domain switch is unavailable without a domain controller, and with an external one (`SMP_DC_MODE=external`: joining there isn't built yet); the Modules page shows it greyed with the reason, and the API answers 409 `module.unavailable` (for a dry run too, in either direction).

**Consequences** (the Modules page warns before the switch, with the number of PCs):
- After a leave **only local Windows accounts can log on**. SMP creates no local accounts; make sure the PCs have one before switching Domain off.
- The domain accounts, groups and the directory sync stay; so does the computer account, which the directory still moves with the PC (room moves) and disables when the device is deleted.
- Every affected PC restarts once (by the rules above).
- Changing the switch back later makes all targeted PCs rejoin and restart again.

## Windows Home, names, other domains

- **Windows Home** cannot join a domain; the agent reports it and does nothing else.
- **Names.** The check is the same on the server and the PC. Hostnames longer than 15 characters or with a space, underscore, dot or accented letter do not pass. A PC renamed in SMP only (the hostname field of the device) is not renamed in Windows.
- **A PC renamed after joining** keeps its computer account (Windows does not rename it); SMP ignores the rename.
- **A PC already in the school's domain** (joined by hand) and not known to SMP: the agent reports "joined" after checking and does not touch it. Note that its account is not below `OU=SMP`, so the directory sync does not adopt it (`docs/directory.md`, Troubleshooting).

## What moves the computer account

The domain join makes the account; the **directory module** keeps it in place afterwards. A device moved to another room (or a room to another building, or either renamed) moves the account to the matching OU, as the same object, so the PC does not lose its trust. A device **deleted** in SMP has its account disabled at once and removed after the retention period. Switching the policy off or resetting a join removes nothing; leaving the domain (Domain off, retire) keeps the account too, so a rejoin reuses it. See `docs/directory.md`, "Computer accounts". The directory status in Settings shows how many computer accounts SMP manages and how many wait for removal.

## One PC per account

A computer account is reset (new machine password, new join file) only for the PC it belongs to, checked twice:

- **The server** never asks for a name that another non-retired device's join holds ("Name taken", `NAME_TAKEN`), and when it asks for the PC's own account it names the account's SID (`expect_sid`).
- **The DC** (`samba-dc/dc-jobs.py`) resets an existing account below `OU=Computers,OU=SMP` only when the request proves it is the requester's: the SID matches `expect_sid`, or the account's `adminDescription` is `smp-device:<id>` of the requesting device (`owner`, sent with every request). The DC puts that tag on every account it makes or hands out. So the same PC retrying after a timeout (the DC made the account, the server never learnt its SID) gets its account back, and a rejoin too; an account of another device, a retired or deleted one's leftover or one made by hand is refused with `code: name_taken` and left untouched. The PC goes to "Name taken" (audit `domainjoin.name_taken`, `"by": "domain_controller"`) and is not asked about again until a person acts: rename, **Retry join** after retiring the old device (which hands its account over by its SID), or delete the account on the DC and **Retry join**.
- **Accounts made before the tags** (before this check) have none: they are reused only with their SID, which the server recorded for every account it got an answer for. One whose answer never arrived (a timeout or restart in the middle of the first join) shows "Name taken" on the retry: delete it on the DC (the PC has not used it), then **Retry join**.

The DC hands out the join file once it has reset the password, even if something around it fails: reusing an account, it moves it to the requested room OU **before** the reset; an account it cannot move stays where it is and the answer says so (`warning`, in the server log and the `domainjoin.provisioned` audit entry); the directory sync moves it later. Dropping the file then would leave the PC with a password the domain no longer has.

## Several units

> **Multi-unit (several schools on one instance) is still being tested and is not stable yet.** Use a single-unit install for production.

An install that hosts several schools (units, `docs/plans/phase11-multiunit-dc2.md`) has one DC and one job queue per unit. A unit with its own `ad_domain` column uses `<SMP_AD_JOBS_DIR>-<slug>` (so `/dc-jobs-<slug>`, made by that unit's DC) and `<SMP_AD_SHARE_DIR>-<slug>`; a unit without the column uses `/dc-jobs` and `/dc-share` themselves, exactly as a single-school install. A join request goes only to the queue of the PC's own unit, with the computer OU of that unit's directory; the `domain` and `netbios` a PC is told are those of its unit's DC. A pass works through the units side by side, so a unit whose DC is down or silent (a request waits up to a minute) does not hold up the others: its PCs show the usual "waiting for the domain controller" and are retried.

## The queue's volume

The join results hold machine passwords, so the queue between `server` and `samba-dc` is in memory: the named volume `dcjobs-tmpfs` (tmpfs, 16 MB, `docker-compose.yml`), shared by the two containers and empty once both have stopped. A join the server was waiting for then is asked again at its next start (with account reuse, which the DC grants to the same device by its tag). Earlier versions used the on-disk volume `dcjobs`; after an upgrade it is unused and can be removed: `docker volume rm <project>_dcjobs` (`docker volume ls | grep dcjobs`). `./uninstall.sh` removes both. The per-school DCs of a multi-unit install have their own in-memory `dcjobs-tmpfs-<slug>`; their old `dcjobs-<slug>` can be removed the same way.

## Limits

- **Trust repair** (rejoining a PC whose machine password no longer matches) comes later (P9-4): a broken trust is only shown.
- **Agents that haven't reported yet.** A PC is skipped until its agent's first heartbeat reports the `domain` capability (every 1.1.x agent has it).
- One domain and one DC per unit; joining is for approved PCs that have an agent.
- SMP removes a PC from the domain only on a Domain-off or a retire (local unjoin, the account stays), never renames a PC and never touches a PC that is already in another domain.
- The reason text of a failure is English (it comes from the DC or the agent).

## Troubleshooting

| What you see | Cause and fix |
|---|---|
| Nothing shows on Devices | No Domain join policy applies to the PC, or the module is not in `ENABLED_MODULES` or the unit switched Domain off, or the PC is not approved yet. Check Devices, "Policies" of the PC (effective policies). |
| Stays at "Waiting for the domain controller", the reason mentions the DC | The server cannot use the queue: `docker compose --profile domain ps`; the `samba-dc` container must run and both containers must mount `dcjobs-tmpfs`; `docker compose logs samba-dc | grep jobs` shows one line per request (`smp-dc: jobs: <id> <name> ok` or `... error: <reason>`). The server waits 60 seconds for an answer, then retries with growing delays; **Retry join** retries at once. |
| "Join failed" with a DC reason | The reason is the DC's (an account of that name already exists outside `OU=Computers,OU=SMP`; the OU is missing; provisioning timed out). See `docs/domain-controller.md`, "The provisioning queue". An account outside `OU=SMP` is usually left from a join made by hand (`djoin`, or "Join a domain" in Windows): leaving the domain on the PC does not delete it. SMP never takes such an account over; delete it on the DC (`docker compose exec samba-dc samba-tool computer delete <NAME>`), then **Retry join**. |
| "Name taken" and no device in SMP has the name | The DC has an account under the name that is not this PC's: left over from a deleted device (disabled, in `OU=Unassigned`, until the directory's retention removes it), made by hand, or made before the DC tagged its accounts. `docker compose logs samba-dc | grep jobs` shows `error: the computer account <NAME> belongs to another computer`. If this PC is meant to have it: `docker compose exec samba-dc samba-tool computer delete <NAME>`, then **Retry join** (a new account is made). |
| `domainjoin.provisioned` with a `warning` | The PC got its file; the DC could not move the account to the room OU (or read it back). The directory sync moves it at its next run; if it stays, see `docs/directory.md`, Troubleshooting. |
| "Join failed" from the PC | The agent's reason is on the line below. On the PC: `C:\ProgramData\SMP\logs\agent.log`, lines starting `domain:` (`RUST_LOG=debug` shows each wait for the restart). The fetch is retried after 1, 2, 4, ... 30 minutes. |
| Stays at "Waiting for the PC to pick up the join" | The PC is off or its agent has no contact with SMP; or its agent is an old one. After 24 hours the file is made again. |
| "Joined, waiting for a restart" for days | Someone stays logged on and the session is never locked or idle at night (the rule is on purpose). Look at `domainjoin.json` in `C:\ProgramData\SMP` (`restart_requested`), and at System events, **event 1074** (the planned restart, user SYSTEM, reason "Operating System: Reconfiguration (Planned)"): if present, the restart was asked for and something blocked or cancelled it; restart by hand. |
| Group changes apply late at logon | `reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Winlogon" /v SyncForegroundPolicy` must say `0x1` on the PC. The agent sets it at join time; a Group Policy that sets it to 0 wins. |
| Every domain logon says "your domain isn't available" (the PC is in the domain) | The PC cannot find a DC: no **Agent DNS** policy applies to it, so Windows asks the school's DNS (the SMP sinkhole), which has no answer for the AD domain. Assign the Agent DNS policy (best: to the whole school, so a reinstalled PC, which is a new device, gets it too). The PC's own logon at boot can still work, from the DC address in the join file, which hides the cause. |
| The join worked but a domain logon fails | `nltest /dsgetdc:<domain>`, `Test-ComputerSecureChannel` (admin PowerShell), and check that `dc.<domain>` resolves on the PC (Phase 7's tunnel/DNS notes). A computer account whose password was reset on the DC shows "Domain trust broken" within 30 minutes. |
| The computer account is in the wrong OU | The directory sync moves it at its next run (`docs/directory.md`); an account made by hand outside `OU=SMP` is never adopted. |
