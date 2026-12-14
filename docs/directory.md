# The directory sync (`directory` module)

Phases 7 and 9 of `docs/plans/domain-tunnel-roadmap.md` (9: computer accounts). Code: `server/smp/modules/directory/`. The domain controller itself (Samba AD, the `smp-sync` account, the files the server reads) is in `docs/domain-controller.md`.

## What it does

SMP is the source of truth for who exists in the school's Windows domain. The `directory` module keeps everything **below `OU=SMP`** of the domain in step with SMP, one way: SMP to Samba, over LDAPS. It creates, renames, moves, disables and deletes accounts, groups and OUs as SMP's users, classes, roles, buildings and rooms change. A change made by hand below `OU=SMP` is overwritten; **nothing outside `OU=SMP` is ever written** (see "Safety").

The module does nothing unless `SMP_AD_DOMAIN` is set and the DC has published its files (see "How it connects"). Without a domain, SMP behaves exactly as before.

### Layout (roadmap section 14.1)

```
DC=ad,DC=iskola,DC=hu
+- OU=SMP
   +- OU=Users
   |   +- OU=Staff        users with a role that carries directory.staff_session
   |   +- OU=Students     every other user with a role
   |   +- OU=Disabled     users with no role (account disabled); users deleted in SMP
   +- OU=Groups          one security group per SMP group (class)
   +- OU=Roles           generated: SMP-Admins, SMP-UnitManagers, SMP-Managers, SMP-Teachers, SMP-Students,
   |                     SMP-Staff, and per building "<Building> - Managers / Teachers / Students"
   +- OU=Computers
       +- OU=<building>
       |   +- OU=<room>
       +- OU=No building  (rooms without a building)
       |   +- OU=<room>
       +- OU=Unassigned
```

Computer accounts are not made by this module: the domain join (module `domainjoin`) makes them, in the OU this module names (`computer_ou_dn`). The sync adopts them and keeps them in the right room OU (see "Computer accounts").

### Who gets an account, and where

- **Every SMP user gets an account**, except users flagged `local_only` (`users.local_only`). `smp bootstrap` flags the first administrator: the break-glass login that works while the DC is down. A user who becomes `local_only` later is treated as deleted (below).
- **OU by roles**, recomputed on every sync, so a role change moves the account: Staff when any of the user's roles holds the `directory.staff_session` permission (the role table decides, so a new role needs no change here), Students when the user has any other role, Disabled (and the account disabled) when the user has none. The same definition gives the `SMP-Staff` group.
- **External DC** (`SMP_DC_MODE=external`): the sync is read-only and runs the other way, users and roles come from the domain's student and staff groups (directory settings; while a field is empty, `SMP_EXT_DC_STUDENT_GROUP` / `SMP_EXT_DC_STAFF_GROUP` from `.env`, asked by the installer, stand in) and SMP writes nothing there. A user in both groups keeps both roles (student and school-wide teacher): the domain's admins own the memberships, SMP doesn't pick one.
- **Disabled in SMP** (`users.disabled`) disables the account (it stays in its OU).
- A new account is created in one operation with a random password nobody knows and "must change at next logon". Real passwords are Phase 8's.
- **Activation seen at the PC:** a user who replaces a one-time (or admin-set) password at a Windows logon screen is no longer "Awaiting activation" after the next full sync (at most `reconcile_interval_minutes` later): the sync reads `pwdLastSet` and, when the domain password was set after SMP's, clears the one-time password state as a portal login would (audit `directory.user.activated`). A new one-time password issued while the sync runs is never cleared (the row is re-checked under a lock; a row another request is changing at that moment is skipped and looked at by the next run, never waited for). A password changed at a PC **after** the one-time password had expired is not an activation (the portal login refuses it too, as "expired").
- **An expired one-time password stops working in the domain too.** Domain passwords never expire on their own, so after the expiry the sync gives the account a random password nobody knows, still "must change at next logon": when the domain still has the one-time password (`pwdLastSet` 0), or when it was changed at a PC only after the expiry. The user's login slip is gone (`otp_secret` cleared, the expiry stays, so the user shows as expired) and the admin issues a new one-time password. Once per one-time password, audited as `directory.user.otp_expired` (with the reason). A password SMP wrote after the expiry (an admin's reset whose new one-time password is being saved) is never touched: the mapping row records when SMP last wrote the user's password (`pwd_set_at`).
- Attributes kept in step: `sAMAccountName`, `userPrincipalName`, `displayName`, `mail`, `description` (the SMP username), the disabled flag and the CN (the display name; falls back to the username; duplicates in one OU get ` (<hex>)`, see "Names").

### Names

- **Logon name (UPN)** is always `username@<SMP_AD_DOMAIN>`. Usernames have no `@` (the rule introduced with this phase). An older name with characters a UPN should not have gets `_`; the sync warns.
- The names `administrator`, `guest`, `krbtgt` and `defaultaccount` (any case) are the domain's built-in accounts: new users cannot get them, and an existing user with such a name is skipped by the sync with a warning (no domain account; the SMP login keeps working).
- **`sAMAccountName`** (the pre-Windows-2000 name, 20 characters at most, none of `" / \ [ ] : ; | = , + * ? < > @`, no trailing dot) is the username when that is valid and free. Otherwise it is generated, `<username cleaned, up to 14 characters>_<5 hex>`, derived from the user's id, so it is the same on every run, and **kept once assigned** while it stays free. The user still logs on by UPN; the sync prints a warning saying so. Names are compared case-insensitively against **every** account of the domain, including the ones outside `OU=SMP`. The first user (by creation time) gets the plain name.
- **A name or UPN already used by an account outside `OU=SMP`** is never taken: the sAM becomes generated; a clashing UPN means the user is **not synced** (warning in the status and CLI; the user's existing account, if any, is left as it is and the user is not treated as deleted).
- **Groups and role groups** have short generated sAMAccountNames (class group `G-<8 hex of the id>`, role group `SMP-<Role>s`, building group `B<6 hex of the id>-<Role>s`); the readable name is the CN and the description. OU and CN names are cleaned of control characters, runs of white space become one space, they are cut to 64 characters, counted as the DC counts them, in UTF-16 units (an emoji is two; the same for the 256 of a display name and the 1024 of a description), escaped (RFC 4514), and made unique among their siblings by a deterministic suffix. Two names count as the same the way the DC compares them: ignoring case and leading, trailing or repeated spaces (`Kiss Anna` and `kiss  anna` are one name). An object that already has its name keeps it: when a renamed user, room or class would now get the name of another object below the same OU, the newcomer gets the suffix and the existing one is left alone. An object an older version named with repeated spaces is not renamed for that alone. Class groups all sit in `OU=Groups`, while two buildings may each have a class of the same name: the newer one is told apart by its building(s) (`10.B (Annex)`, `10.B (Annex, East)`), or by the hex suffix when that is taken too or the class is school-wide. A class keeps a suffixed name it already has (from an older version, or from before it was given a building) while its plain name belongs to another class, so upgrading renames no group; once the plain name is free, the oldest class of that name gets it. Rooms are OUs under their building's OU, so rooms of the same name in two buildings need no suffix.
- **A name that is taken blocks nothing else.** A user's changes are written one by one, the disabled flag first, so a rename the DC refuses never keeps an account enabled that is disabled in SMP, nor holds back its other attributes. When the DC says the new name is taken (two objects that swap names, or an object SMP does not manage), the object gets the name with its suffix for now and the plain name is tried again at the end of the step (and in every later run); while an unmanaged object holds it, the run warns.
- **Role groups** are generated from the role table, never hand-made: one per role (members: everyone holding it anywhere), `SMP-Staff` (everyone in OU=Staff) and, for every role assignable at building or room scope, one per building (members: users with that role in the building, or in one of its rooms).

### Computer accounts

Phase 9. A device that joined the domain has a computer account; this module keeps **where it is** and **whether it is enabled** in step with SMP. It never makes one (the domain join does, with `net offlinejoin provision`), and it never writes a password, an SPN, a name or anything else of the account: only the location, the disabled flag and (for a removed or retired device) the description. Its `adminDescription` (`smp-device:<device id>`) is the domain join's: the DC tags the accounts it makes with the device they are for, and resets one for no other device (`docs/domainjoin.md`, "One PC per account"). Deleting and re-creating an account would break the PC's trust with the domain, so a change is always a move of the same object.

- **Which devices.** A device has a managed account once its row in the domain join's table (`domain_joins`) has a `computer_dn`, or its `state` is `joined`, `joined_pending_reboot` or `ready`; or once the account is mapped here (it then stays managed whatever happens to the row: a policy switched off, a join reset, the module disabled removes nothing). Without the `domainjoin` module (not installed, or not in `ENABLED_MODULES`) there are no new computers, and device events are ignored.
- **Finding the account.** By the mapping (kind `computer`, key = the device's id, `objectGUID`); when it is not mapped yet, by `sAMAccountName` `<NAME>$` (the join's `machine_name`, else the device's host name) **below `OU=SMP` only**. An account of that name elsewhere in the domain is never adopted or touched. An account whose `objectSid` is the one another device's join holds (the account was taken over by a replacement PC with Retry join) belongs to that device: it is not adopted by the old device's name, and a mapping the old device still has to it is dropped (warning in the log), so the account follows the device that uses it. A device whose account is not there yet is not an error (the join makes it); an account deleted by hand is forgotten (adopted again if it returns).
- **Where it belongs.** The room's OU under its building (`OU=Computers/<building>/<room>`), `OU=Computers/No building/<room>` for a room without a building, `OU=Computers/Unassigned` for a device without a room. A **room change, a room moved to another building, a renamed building or room** is one modifyDN (an OU rename carries its accounts along); the account is the same object before and after. A device moved by a network-mode laptop is seen through `core.policy.changed`.
- **Device deleted in SMP.** The account is **disabled** (`userAccountControl` gets `ACCOUNTDISABLE`), its description becomes `device removed from SMP on <date>`, and it is **moved to `OU=Unassigned`** (so the room OU can go); nothing else changes. After `deleted_retention_days` it is **deleted for good**, like a user's. Both steps are audited (`directory.computer.disable`, `directory.computer.purge`, actor "system"/"directory", `building_ids` = the building of the device's room at the last sync). If the device is back before the purge, the account is enabled again and the description removed.
- **Device retired without leaving the domain** (Force retire, or any retire whose PC never reported `left`: a lost or stolen PC still has the account's password). The account is **disabled where it is**, its description becomes `device retired in SMP on <date>`, audited as `directory.computer.disable` (reason "device retired in SMP"). It is not moved and never purged. Reactivating the device, or another PC taking the account over with Retry join, enables it again and removes the description. An account someone disabled by hand is left as it is (and is not enabled again on a reactivate). A normal retire, where the PC left the domain first, leaves the account enabled (the PC no longer has its password).
- **Only a deleted device** removes anything. Switching the `domainjoin` policy off or resetting a join does not, and a retire only disables (above).
- **For the domain join: `computer_ou_dn(db, device)`** (`smp.modules.directory.lookup`) returns the DN of the OU the device's account belongs in, creating the missing OUs (building, room, `No building`, `Unassigned`) first, with one quick LDAP pass in the same way as `ensure_user` (the fixed OUs and that path only; it sees the caller's uncommitted changes; the OUs are mapped, so the regular sync sees them as its own). It raises `DirectoryError` (codes as `ensure_user`: `directory.not_configured`, `dc_not_ready`, `sync_disabled`, `unavailable`, `bind_failed`, and `sync_failed` when the OU could not be made). Ask each time you need it: a renamed building or room changes the DN.
- **Not touched.** A computer account outside `OU=SMP`, the `Domain Computers` default container, and domain controllers.

### Groups mirror exactly

An SMP-managed group's members are exactly SMP's. A member added by hand, including one from outside `OU=SMP`, is removed on the next sync. Members are compared by `objectGUID` (so a moved user is still the same member), read in ranges when the group is big, and written in chunks of 400.

### Deleting

- A user deleted in SMP is **disabled and moved to `OU=Disabled` at once**. To free the logon name for reuse the account is also renamed: `sAMAccountName` becomes `del_<12 hex>`, the UPN `del_<12 hex>@<domain>`, the CN the same, and the description `deleted in SMP on <date>`. Its group memberships go.
- After `deleted_retention_days` (default 30) the account is **deleted for good** (the next sync after the period ends), together with anything Windows or an admin stored below it (a computer's BitLocker recovery keys, for example): the delete is a subtree delete.
- The PCs' startup script removes the local Windows profile of a deleted user (one whose account is disabled in `OU=Disabled` with the description `deleted in SMP on <date>`) at the next start of the PC during the retention period, whatever its age (`docs/domain-controller.md`, "Group Policy baseline").
- Both steps write an audit entry (`directory.user.disable`, `directory.user.purge`, actor "system"/"directory", `building_ids` = the buildings of the user's assignments at the last sync, so a building's managers can read them). The purge entry keeps the account's `sid`: once the account is gone the startup script can no longer tell a leftover profile of it (on a PC that was off for the whole retention period) from any other unknown SID, and that SID is what it can be found by. The server hands the SIDs purged in the last 180 days to the unit's DC (`settings/purged-sids.json`, `smp.modules.agent.dcsettings`), which puts them next to the startup script, and the script removes such a profile at the PC's next start (`docs/domain-controller.md`, "Group Policy baseline"). An entry removed by the audit log retention leaves that list too.
- Where a module kept a deleted user's **name** as text (who added a DNS block or allow entry, also `imported by: <name>`, and who locked a PC in a classroom), it is replaced with `deleted user <first 8 characters of the user's id>` when the user is deleted (the `core.user.delete` audit entry maps it back). The entries stay; an import stays one batch.
- A deleted class group, room or building is deleted in the directory too. An OU is deleted only when empty: one that still holds something (a computer account, a hand-made object) is **kept** and listed in the status (`kept_ous`).
- Only objects SMP made (the mapping table knows them) are ever deleted.

### Unmanaged objects

- Objects **below `OU=SMP`** that SMP did not make (a hand-made OU, user or group) are listed in the status as `unmanaged` and never touched. Exception: a user or group whose logon name equals the one SMP wants is **adopted** (found by name when it is not mapped yet): that is how a lost or restored database recovers.
- User accounts **outside `OU=SMP`** (except Administrator, Guest, krbtgt, `smp-sync`) are listed as `not_managed_users`, read-only.

### How objects are found again

The mapping table `directory_objects` holds, for every SMP thing, the directory object's `objectGUID`, SID (users and groups), sAMAccountName, DN and state. Objects are found by GUID, so a renamed building or a moved room is a rename or a move, not a delete plus a create. The SID of a user is what Phase S matches (`lookup.user_by_sid`). If the table is lost, the next run adopts what is there.

## When it runs

- **After changes**: the `core.user.*`, `core.group.*`, `core.room.*` and `core.building.*` events, `core.device.*` and any `domainjoin.` event (only when the `domainjoin` module is enabled; a room change arrives as `core.device.updated`), a `core.policy.changed` that moves a device to another room, a change of this module's settings, and the Domain feature (module `domainjoin`) being switched **on** for the unit (`core.modules.changed`), so its devices get their computer accounts at once. A burst collapses into one run after 2 seconds; a change during a run gets one more run.
- **Every `reconcile_interval_minutes`** (events are in-process and lost on a crash or restart, and someone may have edited the directory), the first run about 5 seconds after the server starts. A run that failed as a whole (the DC unreachable, the sync account refused) is tried again after 60 seconds. A run that only had errors with single objects is tried again after 1 minute, then after 2, 4, 8 and so on for each such run in a row, but never later than the interval: an object that cannot be synced (a name, a right) does not make every minute a full read of the directory.
- **`POST /api/v1/directory/sync`** and **`smp directory-sync`**.
- One run at a time per school (a lock in the process, and a Postgres advisory lock between the server and the CLI). All LDAP work runs in a thread; the event loop is never blocked.
- A run: reads `OU=SMP` and the rest of the domain's names, computes the desired state, and writes only the differences. A second run with nothing changed writes **nothing** (and logs nothing).
- A problem with one object (a name refused, a bug) is an error for that object; the run goes on. An error that stops the run (the DC unreachable, the sync account refused) is reported once, not once per retry.
- After a run the event `directory.synced` is published (`ok`, `reason`, `writes`, `errors`). When the run changed a domain SID that the agents' config carries (the objectSid of `SMP-Staff` or `SMP-Guests`, or of a guest's account, e.g. a guest made while the DC was down), `agent.config.changed` is published too, so the agents fetch the new config at once; a run that changes none of them wakes nobody. The `SMP-Staff` / `SMP-Guests` SIDs are cached per unit and forgotten by every run.
- Staff sessions (`staff.py`) keep, per unit, whether the staff flag is wanted at all (Monitoring's `staff_exemption`, or the DNS switch with the unfiltered server; kept up to 60 seconds, and forgotten at once when the unit's settings or modules change) and which domain user is logged in at which PC. The latter is kept only while the flag is wanted, and dropped when it no longer is.
- Local administrators (`local_admins_are_staff`, off by default): the heartbeat's optional `user_local_admin` (sent by the Windows agent only for a local account, true when the logon token holds BUILTIN\Administrators, nested groups included; a UAC-filtered administrator counts, elevation does not matter) makes the PC staff when the setting is on, unless the SID belongs to an SMP user (a domain user is always decided by their role). `StaffTracker.local_admins` remembers those PCs (there is no SMP user behind them). The group is read once per logon: a membership changed meanwhile applies at the next logon.
- For Phase 8, `ensure_user(session, user)` / `ensure_users(...)` in `smp.modules.directory.service` make one or a few accounts exist **now** (one directory read, only those users and the fixed OUs), seeing the caller's uncommitted changes, and return the DN.

## Settings

Module settings (`/api/v1/modules/directory/settings`, admin only):

| Field | Default | Range | Meaning |
|---|---|---|---|
| `sync_enabled` | true | | Off: nothing is written to the domain, not even by "Sync now" |
| `reconcile_interval_minutes` | 15 | 5 to 1440 | How often everything is compared with the domain |
| `deleted_retention_days` | 30 | 1 to 3650 | Days a deleted user's disabled account is kept before it is deleted for good |
| `local_admins_are_staff` | false | | On: a local (non-domain) Windows account in the PC's Administrators group counts as staff at that PC (the staff exemptions apply while it is logged in; see "Staff sessions" below). Off: a local account is never staff |

Permission **`directory.manage`**: default role `unit_manager` (and admin). Neither room-scoped nor org-wide, like `software.packages.write`; the endpoints require it school-wide, so a building manager or teacher gets 403.

## API (`/api/v1/directory`, needs `directory.manage`)

- `GET /status`: `state` (`not_configured`, `dc_not_ready`, `disabled`, `idle` = configured, no run since the server started, `ok`, `error`), `detail` (English: why not configured / not ready), `domain`, the three settings, `running`, `last_run` (`at`, `reason`, `ok`, `duration_s`, `writes` per operation add/modify/move/delete/members, `errors`, `warnings`, `error`, `error_code`, `counts`), `last_success_at`, `next_run_at`, `mapped` (users, pending_purge, groups, ous, computers, computers_pending_purge), `unmanaged`, `kept_ous`, `not_managed_users`. The status of the last run is in memory: it is `idle` again after a restart until the first run (a few seconds).
- `POST /sync`: runs now (after a run that is going on) and answers with the run. A run that went through with errors for some objects answers 200 with `ok: false` and `errors`.

Errors (`{"detail", "code"}`): `directory.not_configured` (409), `directory.dc_not_ready` (503), `directory.sync_disabled` (409), `directory.unavailable` (503, the DC cannot be reached or refused an operation), `directory.bind_failed` (503, it refused the sync account), `directory.internal` (500, a bug). `ensure_user` adds `directory.local_only` (409) and `directory.sync_failed` (503). What went wrong with single objects is free English text in `errors` / `warnings`.

Audit actions written by the module (all actor "system", name "directory"): `directory.sync` (one per run that wrote something: reason, writes, counts), `directory.user.disable`, `directory.user.purge`, `directory.computer.disable`, `directory.computer.purge`, `directory.user.activated`, `directory.user.otp_expired`, `directory.user.error` (an error about a user, with its buildings), `directory.sync.error` (an error not about a user, or a run that could not run). The same error text is audited once until a clean run.

## CLI

`smp directory-sync [--org-slug SLUG]` (alias `--org`): one sync now, for a first fill, a restored database or a replaced DC. It prints the counts and what it wrote (`nothing to change` when nothing), notes on stderr. Exit codes: **0** done; **1** failed: no domain configured, DC not ready, sync switched off, DC unreachable, or some objects could not be synced (each printed as `error:`). An org that is not set up yet prints a note and exits 0.

## How it connects

- `SMP_AD_DOMAIN` (and `SMP_DC_IP` for the agents) are set by `install.sh` when the domain profile is on. The DC writes, into the shared volume **`dcshare`** (mounted at `/dc-share`, read-only in `server`; `SMP_AD_SHARE_DIR` overrides): `info.json` (domain, base DN, `smp_ou`, `ldap_url`), `ca.pem` (the DC's own CA) and `sync-password` (the `smp-sync` account's password). Until all three exist and `info.json` names `SMP_AD_DOMAIN`, the status says `dc_not_ready` and nothing runs.
- **LDAPS** to `dc.<domain>:636` (a network alias of `samba-dc` in the compose network). The certificate is verified against `ca.pem` only, hostname check on; connecting by IP does not work, and plain LDAP is never used.
- The account is **`smp-sync`**, with full control on `OU=SMP` only. The DC may rotate its password and may renew certificates: each connection reads `info.json`, `sync-password` and `ca.pem` anew, and a refused connection or bind is tried again after 2 and then 5 seconds (the first connect after a DC restart may be refused for a few seconds).
- Library: **python-ldap** (OpenLDAP's libldap; `smp/modules/directory/ldapclient.py` is the only module that uses it). It has no wheels, so it is compiled: the image's `pybuild` stage has the compiler and the headers, the server image only `libldap2`; for a local `uv sync`, install `libldap-dev` and `libsasl2-dev` (Debian/Ubuntu) or `openldap` (Arch) first. The directory tests run against an in-memory fake DC behind the same interface (`tests/test_directory_support.py`); `tests/test_ldapclient.py` checks the TLS behaviour against a small LDAP server of its own. (Until 1.1.1 SMP used ldap3, dropped for issue #50: it relied on names pyasn1 has deprecated.)

## Safety

- Every write goes through one adapter (`ldapdir.LdapDir`), which refuses a DN that is not **strictly below** `OU=SMP` (compared RDN by RDN, so an escaped comma cannot fool it) before it sends anything, including the target of a move, with a `WriteRefused` that ends the run as `directory.internal`.
- The sync account has rights on `OU=SMP` only, so the DC itself refuses the rest.
- A user whose account could not be synced this time (a name clash) is neither deleted nor removed from groups.
- **Logon checks of domain users** (the portal login) bind as the user with a 10-second timeout, on a few threads of their own (`LOGON_THREADS`), so a DC that hangs cannot hold the server's other work. When 16 checks already wait, the next ones are answered "the domain controller cannot be reached" (503) at once; after 3 checks in a row that could not reach the DC, logons of that domain are refused that way for 30 seconds at a time, until the DC answers again.
- A **locked** domain account is answered like a wrong password (401 `auth.invalid_credentials`; the server log says it was locked), so the answer does not tell that the name is an account. SMP's own per-account login limit applies as for every login, and is kept tighter than the domain's lockout (`docs/security.md`, "Login throttling").
- While the DC **can't be reached**, every failed login of the unit answers 503 `auth.directory_unavailable`, not only those of domain accounts: a login that failed without asking the DC (no such name, a local account, a disabled user) asks it with a bind as an account that cannot exist and a random password. These failures count towards SMP's per-account limit like any other.
- With an **external DC** a synced user logs in as the account the sync bound them to: the account is looked up by its `objectGUID` (`users.external_id`) and the bind uses its DN, never a logon name built from the SMP username. An account that is gone from the domain cannot log in (the next sync disables the user).

## Troubleshooting

| What you see | Cause and fix |
|---|---|
| Status `not_configured` | `SMP_AD_DOMAIN` is empty in `.env`; set it (install.sh does when the domain profile is chosen) and restart `server`. |
| Status `dc_not_ready` | `detail` says which file is missing. `docker compose --profile domain ps`; the `samba-dc` container writes the files when it has started (`docker compose logs samba-dc`). Check that `server` mounts `dcshare` (compose file) and that `info.json` names the same domain as `SMP_AD_DOMAIN`. |
| `directory.unavailable`, "cannot reach the domain controller" | The DC is down or starting (it is retried), `dc.<domain>` does not resolve in the `server` container, or the certificate does not verify (the message says so; a CA that changed shows up on the next try, because `ca.pem` is read again). |
| `directory.bind_failed` | The DC refused `smp-sync`: the password file and the account differ. Restart `samba-dc` (it sets the account to the file's content). |
| `errors` mention "insufficientAccessRights" (LDAP 50) | The object is outside what `smp-sync` may change (a user moved out of `OU=SMP` by hand, or the rights were changed). Restart `samba-dc` to restore the rights. |
| A user has a different Windows logon name than the username | The username is longer than 20 characters or has forbidden characters: the account has a generated sAMAccountName and the user logs on with `username@<domain>`. See the warnings. |
| A user "is not synced" | Their `username@<domain>` or a needed name is used by an account outside `OU=SMP`. Rename or remove that account, or rename the user in SMP. |
| An OU stays after its room or building was deleted | It is not empty (`kept_ous`). Remove what is in it. |
| A joined PC's account is not in its room's OU | The account is not below `OU=SMP` (a PC joined by hand lands in `CN=Computers`): the sync never adopts those. Re-join it through SMP, or move it into the room OU by hand once; it is adopted by name and kept there. |
| An object you made by hand under `OU=SMP` | Listed as unmanaged and left alone; but it will be taken over if it has the logon name SMP wants for a user or group. Put hand-made things outside `OU=SMP`. |

## Several units

> **Multi-unit (several schools on one instance) is still being tested and is not stable yet.** Use a single-unit install for production.

An install that hosts several schools (units, `docs/hosting.md "Several schools on one stack"`) has one domain and one DC per unit, and the sync works per unit:

- A unit with its own `ad_domain` column reads what its DC publishes in `<SMP_AD_SHARE_DIR>-<slug>` (so `/dc-share-<slug>`: `info.json`, `ca.pem`, `sync-password`); the DC's `info.json` must name that domain. A unit without the column uses `SMP_AD_DOMAIN` and `/dc-share` itself, exactly as a single-school install.
- A run, a password reset or change, and a logon check only ever read the folder and open the connection of the unit of the user concerned, and the user principal name is `username@<that unit's domain>`. Nothing is shared between units: the sync account, the CA and the password are read from the unit's own folder on every connection.
- The timer works through all units that have a domain, side by side. A unit's DC being down is that unit's `error` status (and audit entry) only; the others sync as usual. Each unit has its own status and its own schedule, and `GET /status` answers for the unit of the caller.
- A unit that has no domain (no `ad_domain`, and no `SMP_AD_DOMAIN` for the install) shows `not_configured` and is skipped.
- **Each unit needs a domain of its own.** `smp unit add` refuses a new unit whose domain is already another unit's. On an install where two units already share one, the sync never takes over an account or group the other unit has mapped (the error names the other unit) and warns on every run about the objects both units already manage; those stay as they are until one unit moves to its own domain.
- A password set by SMP (reset, change, guest, adoption) is written while the unit's sync lock is held, and only to the account whose `objectGUID` the mapping holds for that user; when the remembered DN now names another object, the account is found again first.

## Limits

- One school (unit) per run; the timer works through every unit that has a domain (see "Several units"), the API acts on the unit of whoever calls it.
- One DC per unit; a user's OU is one of Staff/Students/Disabled; no per-user or per-group exceptions.
- Passwords are not synced by this module (Phase 8); new accounts cannot be used until a password is set. It only reads `pwdLastSet`, to notice a one-time password changed at a PC.
- Computer accounts are only kept in place (location, disabled flag, description of a removed or retired device), never made or changed otherwise; group policy and DNS of the domain are not touched here.
- A computer account made by the join for a device that is deleted before the first sync adopted it is not known to the mapping: it stays where it is (and keeps its room OU alive, `kept_ous`) until someone removes it.
- The status of the last run is not stored: it is empty after a server restart. The mapping and the audit entries are in the database.
- A sync reads the whole of `OU=SMP` and the user and group names of the domain: fine for thousands of accounts (a run with 1,700 users and a 1,700-member group was tested against Samba), not meant for a domain of hundreds of thousands.
