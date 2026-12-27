# Operating SMP

The reference for running an SMP server: installing, updating, backups, access modes, certificates,
DNS, agents and software. For a step-by-step first install, read the
[startup guide](../guides/startup-guide.md); for how the parts fit together, the
[software chart](../guides/software-chart/README.md).

## Installing

The installer downloads the latest SMP release from GitHub (`--ref` picks a
branch or tag, e.g. `--ref main` for unreleased code; `--download-url` a modified SMP from your own
server; `--help` lists the options) into its folder, creates `.env` with random secrets, works out SMP's
addresses (it asks for extra names such as `smp.iskola.hu`), builds and starts the
containers, waits until everything is up, and on first setup asks for the school name
and the administrator's username. At a terminal the questions can be edited, and typing `<` goes back
to the previous one. It ends by printing the administrator's **one-time
password**: sign in at https://localhost (or the LAN address it lists) with it, and
SMP asks you to choose your own. Keep a backup of `.env`; without it the database can't
be opened. As root it also writes `/etc/sysctl.d/90-smp.conf` with
`net.ipv4.ip_nonlocal_bind = 1` (see "DNS filtering"); without root it warns and prints the
command.

## Updating

**Updating:** `./upgrade.sh` in the same folder. It downloads the latest GitHub release and, if
it's newer than the installed one (`[release]` in `Version.toml`), shows what changes,
backs up the database (encrypted with `SMP_BACKUP_KEY` from `.env`) and the files it
replaces into `backups/`, replaces the files and rebuilds. Your data, `.env` and the HTTPS
certificate are kept, and SMP keeps running while the new version builds.
If the new version doesn't build or start, it goes back to the previous one by itself
(the domain controller goes back to its backup only if the new version had already replaced
it; after a failed build it keeps running as it was, with nothing lost);
`./upgrade.sh --rollback` goes back later, files and database. Only the newest backup is
kept. Only one `./upgrade.sh` runs at a time: a second one started meanwhile stops at once
(one waits for a scheduled backup that is running, up to 30 minutes). Once its backup is made,
Ctrl-C, a `kill` or a dropped SSH connection no longer stop it half way: the step that is running
fails and the upgrade goes back by itself (after a dropped connection the rest of its output is in
`backups/<time>-from-<version>/upgrade.log`). If it is cut off anyway (a power cut), the file
`backups/.upgrade-in-progress` stays behind: `./upgrade.sh`, `./install.sh` and
`tools/backup.sh --restore` then refuse to run, and `./upgrade.sh --rollback` goes back to before
that upgrade (then upgrade again). It compares `[release]`. A GitHub release is made for each new minor or major version (1.2.0,
2.0.0); a critical fix to a release gets a new patch tag (1.1.5) and the existing release is moved to
it, so `./upgrade.sh` offers it as a newer version. Other fixes wait for the next minor release.
`./upgrade.sh --ref main` installs the unreleased code of the `main` branch instead (what is being
worked on, not tested as a release; add `--force-components` when `[release]` is the same). If GitHub has no release or can't be reached, `./upgrade.sh` says
so and uses `main`. A newer build in between (e.g. its components
went from `1.1.5 B` to `1.1.5 C`) is installed with `./upgrade.sh --force-components`,
which upgrades when any component's version differs (`./upgrade.sh` alone points this
out). `--force` reinstalls or downgrades whatever the versions say. Before changing
anything it checks that Docker can reach the package registries the rebuild downloads
from (PyPI, npm, Rust crates, Go modules); without internet access it stops there.

**Versions page (administrators).** Menu "Versions" shows:
- the version of each component that runs here (release, server, web interface, agent, site blocker);
- the newest GitHub release, if it is newer, with the version each component gets in it, and a link to its release notes.

It only shows the status: update with `./upgrade.sh`. The server asks GitHub when an admin opens the page and keeps the answer for 6 hours (15 minutes after a failed check). With no internet the page says so and the rest works.

**PostgreSQL 19 only (from 1.1.3 D).** The database is PostgreSQL 19, in the volume
`<project>_dbdata`. Builds up to 1.1.3 C ran PostgreSQL 17 in `<project>_pgdata`, which this
version doesn't read, and there is no move in place: `./install.sh` (and so `./upgrade.sh`) stops on
such an install. With the version that runs it, make a backup (`tools/backup.sh`) and keep it with
`.env`; remove the old volume (`docker volume rm <project>_pgdata`), run `./install.sh`, then restore
the backup (`tools/backup.sh --restore`).
`./install.sh` again first asks GitHub whether a newer version exists. If one does, it
**stops without rebuilding** (exit status 3) and points to `./upgrade.sh`, so upgrading
stays a deliberate step; otherwise it checks the configuration and rebuilds what's
installed. In scripts (or without internet access) use `./install.sh --local`: it
rebuilds what's installed and never checks for or downloads anything. In a git
checkout (development) `./install.sh` uses the checkout's files as they are, and
`./upgrade.sh` refuses: update with git.
The containers that read a script from a bind mount only at start (the tunnel gateway `wg`, `frpc`,
`acme`) are restarted by `install.sh` after `up -d`, so an upgrade takes effect there too: the tunnel and
the public route are down for a few seconds. With the domain controller in LAN mode
(`SMP_DC_LAN_ACCESS=on` or `allowlist`) it also checks that `SMP_DC_IP` is an address of this host and
warns loudly when it isn't ([domain-controller.md](domain-controller.md), "LAN mode"); the upgrade still goes on.
If only the domain controller doesn't become healthy within 10 minutes (Samba may still be converting its
database), the upgrade does **not** go back (that would import the database backup and lose what people did
since): it ends with a warning and exit status 1. Follow it with `docker compose logs -f samba-dc`; if it
doesn't recover, `./upgrade.sh --rollback` goes back. An upgrade cut off while it was still backing up the
files had changed nothing: `./upgrade.sh --rollback` then only removes that incomplete backup folder (and the
`backups/.upgrade-in-progress` file), and a rollback without a folder never picks such an incomplete one.

**What runs before the question.** Nothing of the download: `./upgrade.sh` compares it and lists what changes
with the installed `tools/version.sh` and `tools/release.sh`, which only read the downloaded files. After a yes
(or with `--yes`) the downloaded version's own `tools/release.sh` works out the changes again (if it counts them
differently, it shows its list and asks once more) and its `tools/preflight.sh` checks the network, still before
anything is changed; its `install.sh` then rebuilds. The question is a chance to review what changes, not the new
code: to read the code first, download the release archive yourself, review it, and run
`./upgrade.sh --download-url <its URL> --sha256 <its SHA-256>` (any other download is then refused).

**Pinned images and actions.** The images SMP runs or builds on are pinned by tag *and* digest
(`postgres:19-alpine@sha256:...` in `docker-compose.yml`, the `FROM` lines of `server/Dockerfile`,
`nginx/Dockerfile`, `wg/Dockerfile`, `samba-dc/Dockerfile`, `Site-blocker/school-dns-demo/Dockerfile`,
`agent/Dockerfile.build`, `RCLONE_IMAGE` in `tools/backup.sh`, `SMP_CHECK_IMAGE` in `tools/preflight.sh`), the
web UI's CI Node by its exact version (`node-version` in `.github/workflows/webui.yml`, the one in
`server/Dockerfile`'s `node:24-alpine`), and the GitHub Actions by commit SHA, so a tag moved on
Docker Hub or GitHub can't change what is built. Dependabot (`.github/dependabot.yml`) proposes the
updates for the compose file, the Dockerfiles and the workflows. To move one by hand: pick the new tag,
get its digest (`docker buildx imagetools inspect <image>:<tag>`, the `Digest:` line, the multi-platform
one), and write `<image>:<tag>@sha256:<digest>` everywhere the old one appears (`grep -rn '<image>:'`;
the two `python:3.15-slim` places, `server/Dockerfile` and `tools/preflight.sh`, must stay the same, and
so must `postgres` in `docker-compose.yml` and `.github/workflows/server.yml`, and `rust` in `server/Dockerfile` and
`agent/Dockerfile.build`). For an action:
`git ls-remote --tags https://github.com/<owner>/<action>` gives the commit of the new tag; keep the tag
as a comment after the SHA. An install picks the new images up at its next upgrade.

**The exception: `frpc` updates itself.** It must fit the `frps` on the VPS, which isn't part of SMP, so with the frp
route both follow frp's releases every night ([frps-vps.md](frps-vps.md), "Automatic updates"). `tools/frpc-update.sh`
(a timer like the backups' one; `./install.sh` installs it, `./uninstall.sh` removes it) takes a release once it is
`SMP_FRPC_UPDATE_MIN_AGE_DAYS` days old (default 3), writes the image with its digest into `.env` as `SMP_FRPC_IMAGE`,
and restarts only `frpc`. If the route isn't back in 2 minutes, it restores the version before. It does nothing while a
backup or an upgrade runs. An upgrade of SMP that brings the same or a newer `frpc` removes `SMP_FRPC_IMAGE` again.
To switch it off, set `SMP_FRPC_UPDATE=off` in `.env` (it works at once; `./install.sh --local` also removes the
timer). To go back to the `frpc` that came with SMP, switch it off, delete the `SMP_FRPC_IMAGE` line, and run
`docker compose up -d frpc`. A `SMP_FRPC_IMAGE` that isn't one of frp's own images is left alone.

**Upgrading to 1.1.2: sign-ins and usernames.** Nobody is signed out by the upgrade: the session cookie got a new
name (`__Host-smp_session`), and the sessions open at the upgrade keep working with the old one until they end (at
most `SMP_SESSION_TTL_HOURS`, 12 hours). Usernames no longer differ by case (as in the domain); if a school already
has two that differ only in case (`Kiss.Peter` and `kiss.peter`), the upgrade keeps both and prints them in the
server's log (`docker compose logs server`, "usernames that differ only in case"), and logging in with either name
in another case than its own finds neither. Delete one of each pair (Users page; usernames can't be renamed there),
then make the names unique in the database: `docker compose exec db psql -U smp smp -c "CREATE UNIQUE INDEX uq_users_org_username_ci ON users (org_id, lower(username))"`.
Until then SMP still refuses any new such name.

**Upgrading to 1.1.2: old audit entries, input checks.** The audit log is now trimmed: entries older than the school's
"Audit log retention" setting (365 days unless set) are deleted soon after the server starts, and then every 6 hours, together
with expired sign-in sessions. Export the log first if older entries must be kept. Requests that used to fail with a server
error on odd input (a NUL character, a value too long for its field, a page or date out of range) now get a 422 with
`input.invalid`; a PATCH that sends `null` for a field that can't be empty is refused instead of failing. A schedule made
without a time zone gets the school's own (it used to be a fixed one). An install that was upgraded from a release before
buildings existed keeps what those upgrades did; a new upgrade from such a release now names one building for
room texts that differ only in case, leaves the school's public host name empty,
keeps a site-blocking policy of the old `dns` kind as a disabled DNS policy with its domains (shown in the audit log as
an "upgrade" entry), and leaves staff unfiltered DNS off unless every agent-DNS policy in use had it on for the whole school
(an "upgrade" audit entry says why).

**Upgrading to 1.1.2: secrets as files.** The database password, `SMP_DNS_SYNC_TOKEN`, `SMP_FRP_TOKEN` and
`CLOUDFLARE_API_TOKEN` no longer reach the containers as environment variables (`docker inspect` showed them), but as
Compose secrets (docs/security.md, item 8). Nothing changes in `.env`: the upgrade's `install.sh --local` writes
`secrets/dns_sync_token`, `secrets/frp_token` and `secrets/cloudflare_api_token` from it. From now on, after changing
one of those in `.env`, run `./install.sh --local` rather than `docker compose up -d`; started by hand
(`docker compose up` without `install.sh`), the stack needs those three files first. A rollback to an older version
uses `.env` as before and leaves the files alone. The `frpc` container's health check now also checks that `frpc` is
logged in to `frps` (a connection to its port), not only that it runs.

**Upgrading to 1.1.2: room and class names per building.** Two buildings may now each have a room or a class of the
same name (inside one building a name is still unique; a school-wide class shares its name with no other class). The
upgrade changes no name, in SMP or in the domain: a class group that got a hex suffix in the domain keeps it. The user
import now looks for a class only in the buildings it imports into (and among the school-wide ones), so a file that names
a class of another building makes a new class instead of being refused. Going back to an older version (`./upgrade.sh
--rollback` restores the database backup) is not affected; a database downgrade past this release by hand fails while two
rooms or two classes share a name: rename one of each pair first.

On the host of a **second domain controller** (a folder made by `./install.sh --replica-dc`,
`SMP_DC_ROLE=replica` in `.env`) `./upgrade.sh` does a shorter job: the same download,
comparison and file replacement (the replaced files are kept in `backups/`), then only
`docker compose build samba-dc` and `up -d samba-dc` (never `install.sh --local`, which would set up an SMP
server there), a wait until the replica is healthy, and `samba-tool dbcheck --cross-ncs` and
`drs showrepl` (and the same `SMP_DC_IP` check). No database or domain backup is made (a replica is re-joined, never restored); if the new image
doesn't build or start, the old files and image come back. Upgrade the first domain controller's host first
([domain-controller.md](domain-controller.md), "Upgrading").

## Backups

**Backups.** Besides the backup before each upgrade, SMP backs itself up on a schedule: the
database and, if you set one up, the Windows domain controller, encrypted with `SMP_BACKUP_KEY`
and checked by reading them back, into `backups/scheduled/<date-time>/` in the install folder.
`./install.sh` asks how often on a new install; `SMP_BACKUP_INTERVAL` in `.env` is `off`,
`hourly`, `daily` (the default, also for an `.env` without the line) or `weekly`, and
`SMP_BACKUP_KEEP_DAYS` how many days they are kept (default 14; the newest one is always kept,
and upgrade backups are never removed). However old they look, the newest backups the interval makes
in that time are never removed (14 with daily, 336 with hourly, 2 with weekly; at least 2): a server
clock that jumps ahead would otherwise make every backup look old at once. The newest backup with the domain in it is
never removed either, so a domain controller that is down for weeks doesn't lose its last one. The same holds on the
remote. A mistyped backup setting in `.env` stops the run with its reason, before anything is made or deleted. Backups of another database server are never removed
either: after a rebuild, the backups you copy back into `backups/scheduled/` (or fetch from the
remote) keep their old dates, and the new install's first scheduled run would otherwise remove
them before you restored one. Delete those by hand once you no longer need them (the run says
how many it kept). After editing them run `./install.sh` again (or, as root,
`tools/backup.sh --install-timer`). The schedule is a systemd timer (a cron file where there is no
systemd) installed by `./install.sh` and removed by `./uninstall.sh`; a run that failed shows in
`journalctl -u smp-backup-*` and `systemctl status`. A backup is skipped while an upgrade runs.
When a domain controller isn't running, the database's backup is still made and kept, but the run
fails and names the domain controllers left out (the home page card, `tools/monitor.sh` and the
journal show it). The outcome of the last run is also in `backups/scheduled/.last-run`.
`tools/backup.sh --list` shows them; `tools/backup.sh --restore backups/scheduled/<date-time>`
puts one back (the database, and the domain controller when the backup has it; everything done
since is lost, the replaced database is kept as `smp_before_restore`). If the domain controller
can't go back to the backup (with a second domain controller it never does), this is found before
anything is stopped, and it asks whether to restore only the database (with `--yes` it stops,
nothing changed). Each backup also holds `nginx/certs/` (`certificate.smpbackup`, encrypted like the rest): the HTTPS certificate the PC
agents trust, its key and the hidden `.self-signed-names`. A restore puts it back (the one it
replaces is kept as `backups/certificate-before-restore.smpbackup`), so the PCs accept a rebuilt
server; nginx keeps a self-signed certificate as long as the names in it are `SMP_SERVER_NAMES`.
A restore takes a backup of the installed version or of an older one (SMP brings the database up
to the installed version when it starts, as after an upgrade). A newer version's backup, or one
whose database has migrations the installed version doesn't have (a development build), is
refused before anything changes: upgrade to that version first (`./upgrade.sh`, or
`./upgrade.sh --ref <branch or tag> --force`). After a restore (and after an upgrade goes back),
software installers uploaded since the backup are kept for 30 days instead of being removed as
unused at the next start, and the home page's backup card shows the last run again (not what the
restored database remembered).

**Users' files (My files) in the backups.** Each scheduled backup also saves the contents of the users'
files (`SMP_BACKUP_FILES=no` in `.env` leaves them out, to save disk). They go to
`backups/scheduled/files/`, shared by all the backups: each content is stored there once, encrypted with
`SMP_BACKUP_KEY` like the rest, under a name that means nothing without the key. A run adds only the
contents it hasn't stored yet, so after the first run it is quick. Each backup folder gets
`files-index.smpbackup`: which contents were on the server then. Pruning deletes the contents no remaining
backup lists. That folder needs about as much disk as the files themselves, plus what was deleted or
changed within `SMP_BACKUP_KEEP_DAYS`. A restore puts back the files the backup lists and the server lacks.
It never removes or changes a file on the server. A file made after the backup is not lost either: the
contents stay on the server for 30 days, and each PC that synced after the backup gives back what it has
in `Documents\SMP` under the same name. A file that was deleted after the backup comes back too; a file
changed on two PCs is kept twice, as with any conflict. `./upgrade.sh --rollback` does the same, without
the backup's files (an upgrade doesn't touch them). Backups made before 1.1.3 B have no files: a restore of
one says so and leaves the files as they are.
Uploaded software installers (the `softwaredata` volume) are not in the backups. After a restore onto a
new machine, packages whose file is gone show "file missing" in Software (their computers report the install as
failed): upload the installers again.
A backup only opens with the `SMP_BACKUP_KEY` in `.env`: keep `.env` and `secrets/` (the domain
Administrator's password) safe **away from this server**, or the backups are no use after a disk
failure; a copy of `nginx/certs/` there too saves the PCs if the backups are lost as well. The
backups also stay on this server; to keep a copy off it too, set up a remote (below).

**Backup status on the home page.** After every scheduled run, and when `./install.sh` (or
`tools/backup.sh --install-timer`) sets the schedule, `tools/backup.sh` tells the server how it went (`smp backup report`, a
one-off server container, audited as `core.backup.report` with the interval and outcome, not the message); administrators see a **Backups** card on the home page: when the last good backup was made, whether
the last run failed (with the reason), whether the copy off the server worked, and a warning when the last good backup is older
than twice the interval (the timer stopped or runs keep failing) or none was ever recorded. With `SMP_BACKUP_INTERVAL=off` the
card only says the schedule is off (and when the last backup was). Reporting is best effort: if the database is down the run still keeps its exit code, and
the journal says `can't tell SMP how the backup went`. A run that is killed outright reports nothing; the card then turns to
the warning once the interval has passed twice.

**Copy to another place (rclone).** After each scheduled backup SMP can copy it to any storage rclone
supports (Backblaze B2, S3, SFTP, Google Drive, ...) and delete the copies there once they are older than
`SMP_BACKUP_REMOTE_KEEP_DAYS` (default: the same as `SMP_BACKUP_KEEP_DAYS`). The newest 3 there are
never deleted, nor those of another database server (`db-cluster`: a rebuilt server's, the old
server's backups stay until you delete them there by hand), and an install's first backup (or one
without `db-cluster`) deletes nothing there. For a remote that must not be deleted from (an
append-only key, S3 object lock, a bucket with its own lifecycle rules) set
`SMP_BACKUP_REMOTE_PRUNE=no`: the copies are only added there, old ones go by the remote's own
rules, and `--remote-test` leaves its small test file. The users' files go to `files/` there: each
content once, never sent again, and deleted there (when deleting is on) once no backup on the remote lists
it. `--remote-fetch` also brings back the contents the fetched backup lists. rclone runs from its Docker
image (`rclone/rclone`, pinned in `tools/backup.sh`); nothing is installed on the host.

1. `tools/backup.sh --remote-config` runs rclone's own questions (`n` for a new remote, a name, the type, the
   keys; `q` to finish). The remote's login goes into `secrets/rclone/rclone.conf` (mode 600). It is **not** in
   the backups: keep a copy away from this server like `.env`, or run the command again after a disk failure.
2. In `.env`: `SMP_BACKUP_REMOTE=<remote name>:<folder>`, e.g. `b2:my-bucket/smp`. Use a folder meant for
   SMP backups only.
3. `tools/backup.sh --remote-test` writes, reads and deletes a small file there and says if it works.

A remote that needs a browser sign-in (Google Drive, OneDrive, Dropbox) can't finish step 1 on a server without a
browser. On a computer that has one, with the same rclone version as in `tools/backup.sh` (`RCLONE_IMAGE`), run
`rclone authorize "drive"` (or `"onedrive"`, `"dropbox"`), sign in, and copy the token it prints. In
`tools/backup.sh --remote-config` choose that type and answer `n` to "Use web browser to automatically authenticate"
(or "Use auto config?"), then paste the token when asked.

Only the encrypted `*.smpbackup` files go out, plus `installed-version`, `db-revision` and `db-cluster` (the SMP
version, the database revision and the database server's identity, one line each, no secrets); only those are ever deleted on the remote. The copy comes after the local
backup is finished. If it fails (no network, a full or wrong remote) the local backup is untouched, the run
exits with an error (so `systemctl status` / the journal show it: `copy to ... failed`), and the next run copies
what is missing. The backup is useless without `SMP_BACKUP_KEY`: that key must **not** only live on this server.

To restore from the remote (e.g. on a new server with your `.env` and `secrets/rclone/` back in place):
`tools/backup.sh --remote-list` shows what is there, `tools/backup.sh --remote-fetch <date-time>` downloads one
into `backups/scheduled/` (it holds the backup lock meanwhile, so a scheduled run doesn't start), then
`tools/backup.sh --restore backups/scheduled/<date-time>` as above. On a rebuilt server keep
`SMP_BACKUP_REMOTE` empty in `.env` until the restore is done, except while you fetch (set it, fetch, empty
it again): the new, still empty install's scheduled backups then stay on the server instead of going next
to the ones you need.

## Monitoring

`tools/monitor.sh` runs the checks you list in a small config file and alerts **on a change only** (a
failure once, the recovery once; a state file keeps track), by webhook (ntfy, Slack, Discord: `webhook_field`)
and/or e-mail through `sendmail`.

```sh
cp tools/monitor.conf.example /etc/smp-monitor.conf   # then edit: keep what applies to this machine
tools/monitor.sh --test-alert                         # does the channel work?
tools/monitor.sh -v                                   # run once, show every result
tools/monitor.sh --install-timer                      # every `interval` minutes (systemd timer; cron fallback). root.
tools/monitor.sh --status                             # the state as of the last run
```

Useful checks: on the school's server `stack <folder>` (every container running and healthy), `backup <folder> 36`
(the newest scheduled backup is at most 36 hours old for daily backups, not dated in the future, and the last run
neither failed, nor failed to copy it off the server, nor left out a domain controller) and `disk`; for the public
route, on the VPS `service frps` and `tcp` of its control port, and from outside `url https://<host>/readyz`
(`/readyz` also fails while the database is down, `/healthz` only checks that the server runs) and
`cert <host> 443 14` (certificate days left). The monitor can't tell you when the machine it runs on is dead: use
an independent watcher for that (any external uptime service that hits `https://<host>/readyz`). The `udp` check
only notices an ICMP "port unreachable"; it is a hint, not proof that WireGuard works.

## Users' files on a file server

The contents of the users' files (My files) are kept in the `filesdata` Docker volume on this server by
default. They can live on another machine instead: an NFS export, an SMB share, or a folder this host
mounts itself (`path`: Kerberos, a credentials file, iSCSI, a NAS mounted by `/etc/fstab`, ...). The PCs and
the portal still talk only to the SMP server; only where the server keeps the contents changes. The
database stays on this server.

- **A new install** asks `Users' files (local, nfs, smb or path)` after the backup questions (with
  `--answers`: `FILES_KIND`, `FILES_ADDR`, `FILES_USER`, `FILES_PASS`, `FILES_OPTS`). The SMB password is
  never written to `.env` or the answers file. If the share can't be used, the install stops before the
  containers start; fix the share, or delete the `SMP_FILES_STORE_KIND` line in `.env` to keep the files on
  this server, and run `./install.sh` again.
- **A running install** moves with `tools/files-storage.sh` (`--help` for everything):

  ```
  tools/files-storage.sh status
  tools/files-storage.sh nfs  nas.school.lan:/export/smp
  tools/files-storage.sh smb  //nas.school.lan/smp --user smp
  tools/files-storage.sh path /mnt/smp-files
  tools/files-storage.sh local
  ```

  It takes the backup lock, makes a Docker volume that mounts the share, writes the store's marker and
  runs the server's own check on it. Then it copies the files while SMP keeps running, stops the server,
  copies what came in meanwhile (seconds, not the whole copy again), writes `SMP_FILES_VOLUME`,
  `SMP_FILES_STORE_ID`, `SMP_FILES_STORE_KIND` and `SMP_FILES_STORE_ADDR` into `.env`, adds
  `docker-compose.files-ext.yml` to `COMPOSE_FILE` and starts the server again. If anything before the
  stop fails, nothing changed. Every copied content is read back and its SHA-256 checked. The previous
  place is never changed or removed: `local` goes back (it copies in the other direction), and the
  same command with a share used before and its `--store-id` copies only what that share lacks. Not on a
  replica DC host (it has no users' files).

**What the share needs.**
- Writable by the server's user, **uid 10001** (gid 10001). For SMB the mount itself maps every file to that
  user (`uid=10001,gid=10001`); for NFS and `path`, give the folder to that uid on the file server (or squash
  to it). The folder must be empty when SMP first uses it (snapshot folders such as `.snapshot` and
  `lost+found` are fine).
- An atomic rename and a working `fsync`: SMP writes each content to a temporary file, syncs it and renames it.
- NFS: version 4.2 by default (`--options nfsvers=4.1` for an older server), always `hard`: a file server that
  goes away makes the server wait, never write half a file. SMB: version 3.1.1 with encryption (`seal`); the
  password can't contain a comma (Docker passes mount options as one comma separated list). `--options`
  adds mount options (e.g. `domain=SCHOOL`).
- Its own place: one SMP install per share (or folder of a share). The marker `.smp-files-store` holds the
  store's id; a server whose `.env` names another id refuses the folder.

**While the file server is away.** The server checks the share every 30 seconds (read the marker, then
write, sync, rename, read and delete a small file; at most 30 seconds). Until a check passes, My files
answers "the file server ... is not reachable" (503 `files.storage_unavailable`) in the portal and to the
PCs, which keep their files and try again; nothing is deleted meanwhile (the clean-up leaves the
contents alone). `smp files-backup` refuses too, so a scheduled backup that saves the files fails and keeps
nothing until the share is back (the home page's Backups card says so), and `tools/backup.sh --restore`
stops before it changes anything.
Settings → Cloud folders shows where the files are, the free space, whether the share is reachable and the last
problem. Everything works again within 30 seconds of the share coming back.

**Backups.** The scheduled backups keep saving the users' files from the share (`SMP_BACKUP_FILES`, on by
default). A file server with its own snapshots and backups can set `SMP_BACKUP_FILES=no` in `.env`; then the
backups have no files, and after a database restore the PCs still give back what the share lacks.
`./uninstall.sh` leaves the share and its Docker volume as they are.

## When the server doesn't start

If the server doesn't come up, `docker compose logs server` starts with a plain
explanation (e.g. a database password that no longer matches the existing database).

If after a reboot `docker compose ps` shows `dns-sinkhole` as `Exited (128)` with "cannot
assign requested address" in its log, Docker started before the host had its LAN address and
never retries a failed port bind. Start it with `docker compose up -d dns-sinkhole` and set
`net.ipv4.ip_nonlocal_bind = 1` (see "DNS filtering") so it doesn't happen again.

While the database is down or restarting, the server answers `503` (`db.unavailable`, "try again
in a minute") instead of an error page, and logs one line per minute (`database unavailable`,
with how many more requests failed since) instead of a traceback per request. Once the database
is back nothing needs restarting.

Each container's log is kept by Docker in at most 5 files of 10 MB (`json-file`, set in
`docker-compose.yml`), so the logs cannot fill the disk. nginx leaves the agents' successful
frequent polls out of its access log. Containers made before an upgrade keep their old setting
until they are recreated, which `upgrade.sh` does.

API docs: https://localhost/api/docs (administrators only).

## Web traffic and certificates

All web traffic goes through **nginx** (ports 80 and 443; change them with
`SMP_HTTP_PORT` / `SMP_HTTPS_PORT` in `.env`):

- requests for SMP's own names (`SMP_SERVER_NAMES`) get the portal, always over HTTPS;
- any other name is a site the DNS filter blocked, and gets the block page.

HTTPS starts with a self-signed certificate (browsers warn once). For a real one, put
`fullchain.pem` and `privkey.pem` into `nginx/certs/` and run
`docker compose restart nginx`; SMP never overwrites a certificate you provide.

The self-signed certificate is made once, for `SMP_SERVER_NAMES`, and then kept: the PC agents
trust exactly that certificate. When `SMP_SERVER_NAMES` changes later, nginx keeps the old one and
`docker compose logs nginx` shows a warning with the names it is for. To get one for the new
names, delete `nginx/certs/fullchain.pem` and `nginx/certs/privkey.pem`, run
`docker compose restart nginx`, and then run `smp-agent.exe install` again on every PC (they
refuse the new certificate until then). A name of only digits and dots that is not a valid IPv4
address (`192.168.1.300`) is left out of the certificate with a warning.

**Health checks.** `https://<host>/healthz` answers as long as the server process runs;
`https://<host>/readyz` also checks the database and answers `503` while it can't reach it. Point
monitors and uptime services at `/readyz`.

## Access modes

**Access modes** (`SMP_ACCESS_MODE` in `.env`; `./install.sh` asks on a fresh install, existing installs stay `local`):

- `local` (default): SMP is reachable on the school network only. Nothing else is started or opened; this is how SMP has always run.
- `hybrid` and `online`: SMP is also reachable from the internet through a small public server (a VPS) that runs `frps`, frp's server. `frpc`, a container of the compose profile `frp`, connects out from the school to it, so the school opens no inbound port, and the traffic arrives at a separate internal HTTPS listener of nginx (`SMP_PROXY_PORT`, default 8443, never published) that is used only by `frpc`; SMP then sees the real client addresses. The LAN listener on 443 is unchanged. TLS ends in the school's own nginx, so the VPS can't read or change the traffic. `./install.sh` sets up the same route for both modes; what makes an install hybrid is **Settings → Device agents → Server address on the school network**: with it, each PC tries that LAN address first and falls back to the public route by itself (this needs a certificate the PCs' Windows trusts for the public name, e.g. Let's Encrypt). Left empty, PCs always use the public route (online). Features that work outside the school need this route; without it everything keeps working inside the school only.
- `SMP_PUBLIC_PORT` (default 443) is the HTTPS port PCs use on the public name when it isn't 443 (e.g. a router that forwards public 8443 to this server's HTTPS port, or a VPS whose frps serves 8443). It only changes the address handed to PCs (the install command, `./install.sh`'s summary and its firewall hints: `smp.iskola.hu:8443`); it configures nothing itself. **With frp** the port is the VPS's: `frps.toml`'s `vhostHTTPSPort` and the VPS's firewalls must be that port (frpc registers the name and never sees the public port, so it doesn't use `SMP_PUBLIC_PORT`; one frps serves one port for all its schools, [frps-vps.md](frps-vps.md)). **Without frp** it is the port the router forwards to this host's HTTPS port.
- Settings: `SMP_PUBLIC_HOSTNAME` (the public name, e.g. `smp.iskola.hu`, with a DNS record, "DNS only", pointing at the VPS), `SMP_FRP_SERVER_ADDR`, `SMP_FRP_SERVER_PORT` (default 7000) and `SMP_FRP_TOKEN` (the shared secret configured in `frps`). Setting up the VPS: [docs/frps-vps.md](frps-vps.md). When someone else runs the VPS, what to ask them for and where each value goes: [the startup guide](../guides/startup-guide.md), section 2.3. `frpc` names its proxies after the route's first hostname (`smp-https-<hostname>`; see [frps-vps.md](frps-vps.md), "Names and the HTTPS port").
- **Without frp** (`SMP_PUBLIC_ROUTE=direct`; `./install.sh` asks, default `frp`): for a server that the internet can reach itself (a public address of its own, or the router forwards ports to it). `frpc` is not started (leave `frp` out of `COMPOSE_PROFILES`), there is no PROXY-protocol listener, and the public traffic arrives at nginx's 443 like the LAN's. Point `SMP_PUBLIC_HOSTNAME`'s DNS record at that public address and forward **only** TCP 443 (or the port in `SMP_PUBLIC_PORT`, if the public side isn't 443) to this host's HTTPS port and, for the device tunnel, the WireGuard UDP port (`SMP_WG_PORT`, default 51820; set the tunnel's public endpoint in SMP to the public name). Never forward 53 or 80: the DNS filter and the block page are for the school network only. The `SMP_FRP_*` settings are not used.

The public name needs a certificate that browsers and the PCs already trust (a self-signed one is refused there); `SMP_CERT_MODE` picks how you get it:

- `manual` (default): `fullchain.pem` and `privkey.pem` in `nginx/certs/`, as above, and you renew them.
- `letsencrypt-cloudflare`: the compose profile `acme` gets a Let's Encrypt certificate by DNS validation through Cloudflare (the domain's DNS must be at Cloudflare) and writes it to `nginx/certs/fullchain.pem` and `privkey.pem`; its working files stay in `nginx/certs/` too. It needs `SMP_ACME_EMAIL` and `CLOUDFLARE_API_TOKEN`, a token that may edit DNS records of that one zone and nothing else (`.env`, mode 600). Certificates last 90 days; the `acme` container renews them before they expire, and with `SMP_CERT_RELOAD=1` (set by the installer) nginx notices the new file within a minute and reloads without a restart. `SMP_ACME_STAGING=1` is a dry run against Let's Encrypt's test service: it checks the token and the DNS challenge, but never installs the (untrusted) test certificate; set it to `0` for the real one.

## Extra host names

One school can answer on more names than `SMP_PUBLIC_HOSTNAME`, e.g. a wildcard plus the bare name (`*.iskola.hu,iskola.hu`; a wildcard does not cover the bare name): `SMP_SERVER_NAMES` (nginx), `SMP_FRP_DOMAINS` (the names `frpc` registers at the VPS; empty = `SMP_PUBLIC_HOSTNAME` only) and `SMP_CERT_NAMES` (the names on the Let's Encrypt certificate; a wildcard needs `letsencrypt-cloudflare`, DNS validation, or your own wildcard certificate; empty = `SMP_PUBLIC_HOSTNAME` only). DNS needs a record for each name at the VPS ([frps-vps.md](frps-vps.md)). There is one school, one WireGuard UDP port and one server per install.

## Second domain controller

**Second domain controller.** A replica of the school's domain controller on another host of the school network keeps LAN PCs logging on when the first one's host fails: `./install.sh --replica-dc` in a fresh SMP folder on that host. PCs over the tunnel keep using the first one. See [docs/domain-controller.md](domain-controller.md), "Second domain controller".

## External domain controller: rotating the bind account

With an external domain controller (`SMP_DC_MODE=external`), the one bind account (`smp-read`) is used by the directory sync, the sign-in lookups and, when joining is on (`SMP_EXT_DC_JOIN=on`, the `ext-join` helper), the joins. To rotate its password: set the new one in AD, write it into `secrets/ext_dc/bind_password` (mode 644), nothing more: the server and the helper read the file again when they need it. If something still fails, `docker compose restart server ext-join`. With joining on, rotate after any suspected compromise of the server too (it holds a credential that can create, delete and reset computer accounts in the join OU). Details and the delegation: [domain-controller.md](domain-controller.md), "Joining PCs to the external domain". Built, not yet tested against a real Windows DC.

## DNS filtering

The stack also runs the Go DNS sinkhole on **port 53 (UDP/TCP) of this server's LAN
address** (`SMP_SINKHOLE_IP`): give that address to the school's computers as their
only DNS server, ideally through the school's DHCP (DNS server option) rather than on
each PC, and don't add a public DNS as a secondary one (clients would use it to get
around the filter). Give the server a fixed address. Windows can't use a DNS server on
any other port; on a test machine whose port 53 is taken, `SMP_DNS_PORT=1053` in `.env`.

Blocked names resolve to the same address, where nginx shows the block page. Blocklist
changes made in the web UI or API are stored in PostgreSQL and synchronized to the
sinkhole, which keeps the last synced lists on a volume and keeps filtering while the
server is down; `./install.sh` re-syncs on every run (`smp dns-sync`, audited as `dns.sync` with the counts and whether the sinkhole took them). The server also checks
the sinkhole every minute and pushes the lists again if an earlier push failed, after its own
restart (once), or when the sinkhole lost its lists, so a sinkhole that was down during an edit
catches up by itself. Only nginx and the DNS port are published.

**Agent DNS failure mode:** on the PCs with an Agent DNS policy, the agent's own resolver is the
adapters' only DNS server in both modes (an earlier agent kept the PC's previous servers behind it
with `fail_open`; Windows would go there whenever one name was slow, and the new agent takes them
away at its first start). `fail_open` gives the PC its own DNS servers back only while no route to
the sinkhole has replied for about 45 s, and takes them back when one replies; `fail_closed` never
does. Prefer `fail_closed` wherever an unfiltered fallback isn't acceptable (exams, younger
students); `fail_open` suits laptops that leave the school.

**Extra blocked sites per building, room or computer:** on Policies, create a policy of type
`dns` with the extra domains and assign it to a building, room or computer. Each domain blocks its
subdomains too. The most specific assignment wins: a room's list replaces the building's list
(they are not added together); the school's own block list still applies everywhere, and the
school's allowlist does not lift these blocks. It needs Agent DNS on the computer: the sinkhole
itself can't tell computers apart, so the agent and the server's DNS-over-HTTPS route apply the
extra list (agents older than this release only when they resolve through the server, not over
the LAN or the tunnel; their browsers still block the sites). A staff member's unfiltered
session skips it.

The **unfiltered upstream** for staff (Agent DNS settings) may be an IP address or a host name
(`resolver.school.local`, default port 53); a name is resolved by the SMP server itself, so it must
resolve from inside its container. If the upstream does not answer (or the name does not
resolve), staff PCs use the filtered path for the next 20 seconds instead of waiting for it each time.

At boot Docker can start before DHCP has given the host its LAN address, and a container
whose port bind fails (the sinkhole on `SMP_SINKHOLE_IP`:53, or a domain controller with LAN
access on `SMP_DC_IP`) is never retried. `./install.sh` therefore writes
`/etc/sysctl.d/90-smp.conf` with `net.ipv4.ip_nonlocal_bind = 1`, so a bind to an address the
host doesn't have yet works. Without root it warns and prints the command:
`echo 'net.ipv4.ip_nonlocal_bind = 1' > /etc/sysctl.d/90-smp.conf && sysctl -p /etc/sysctl.d/90-smp.conf`.

DNS filtering is a per-school feature on the **Modules** page (or `smp modules --disable dns`: see below).
It can't be switched off while Domain is on and available, and Domain can't be switched on
while it is off: only the agent's resolver knows the AD domain, and without it the PCs use the
LAN's DNS and domain logons fail ([docs/architecture.md](architecture.md), "Feature switches").

`smp modules` lists the school's features; `--enable FEATURE` / `--disable FEATURE` switches one
(`--yes` skips the question below). It runs the same checks as the Modules page: a feature that needs one
that is off, or is needed by one that is on, a Domain switch without a usable domain controller, or DNS on
while the school's sinkhole doesn't answer is refused with the reason, and nothing is changed. Switching Domain
prints how many PCs it will move (`will_join`, `will_leave`, `too_old`) and asks `[y/N]` first (no terminal
counts as no; `--yes` answers yes). The CLI runs in its own process, so the running server doesn't hear the
switch at once: it reads the switches every 5 seconds and then announces each change like the web
page does (agents and modules react within a few seconds; DNS lists are pushed by the command itself).

`smp policies-seed [--domain-join] [--tunnel]` makes the whole-school policies `install.sh` offers at the
first-time setup: `--domain-join` an Agent DNS and a Domain join policy, `--tunnel` a Tunnel policy (all enabled, assigned to
the whole school at priority 0, audited as the CLI). Per kind it does nothing when the school already has a policy of that
kind, so it can be run again safely. `smp tunnel-seed` is still accepted but does nothing: the device tunnel's endpoints
and ports come from `.env` (Settings → Device tunnel only overrides them). The school name under Settings → Core renames
the school: it is what the portal and `smp status` show (audited as `core.unit.rename`).

## Computers (agent)

**Computers (agent).** `./install.sh` also builds the Windows agent, and SMP offers it at
`https://<smp address>/downloads/smp-agent.exe` (and under **Devices → Agent for
Windows**, with its checksum): everything stays on your own server. The agent is built for
the address `./install.sh` wrote as `SMP_AGENT_SERVER` in `.env` (the public name on hybrid and
online, else the server's LAN address). On each PC double-click it (it asks for administrator
rights and shows a small install window with that address filled in), or run, as administrator,
`smp-agent.exe install` (`--server <address>` to use another). The
PC then shows up in **Devices → Waiting for approval** with a fingerprint; approve it
if the fingerprint matches what the PC printed, and put it in a room (fixed, or
"by network" for laptops that move between rooms/VLANs). Teachers then see the room's
screens on the **Monitoring** page, while the page is open; the PCs show an SMP tray
icon all the time, in colour while their screen is being viewed. From there they can also lock the
screens, take over one PC, shut down, restart or sign out a room's PCs, open a link on them, or wake
them up (below). After that first
install the agents update themselves to the version SMP offers (it comes with every SMP
update; **Settings → Device agents** can switch it off), and reconnect by themselves
when SMP was away. A PC on which the new version keeps failing to start goes back to its
own and, after 5 failures in a row, stops trying that build: **Devices** then shows
**Update stopped** on it (the tooltip has the reason). It tries again once SMP offers
another build, or when you switch automatic updates off and on again (or take the PC out
of the pilots and back). **Delete** on a PC's row, `smp-agent.exe uninstall` and the **Uninstall** button of
the Start-menu entry **SMP Agent** remove it completely: the PC leaves SMP's domain, gets its own DNS
back, the agent and its files go, and SMP removes the device and its computer account (**Retire**
keeps the agent). See [agent.md](agent.md).

## Power actions and Wake-on-LAN

On the **Monitoring** page teachers can shut down, restart or sign out a room's PCs, open a link on them, or wake them up (permissions `classroom.power` and `classroom.open_url`, teachers by default, only for their rooms).

- **Who gets it:** only online PCs whose agent can do it (1.1.x agents are counted as "unsupported"). A PC with a staff member signed in is skipped while the staff exemption is on.
- **How long:** an order waits 2 minutes for the PC. A PC that was off does not shut down when it starts later.
- **Wake-on-LAN** needs three things:
  - Wake-on-LAN is on in the sleeping PC's BIOS and network card.
  - SMP knows the PC's MAC address (Devices).
  - An online PC with a recent agent is in the same network (the room's subnets, else the PC's /24). It sends the packet; SMP picks up to 2 per network. Routers don't pass the broadcast, so a PC in another network can't wake it.
- **The answer** counts the PCs it told, those already on, those without a MAC or agent support, and those with no PC to send the packet (`no_relay`).
- **Wi-Fi PCs:** a PC with only a per-user Wi-Fi profile is offline at the sign-in screen. A remote restart works, but SMP can't reach the PC again until someone signs in. Give such PCs an all-users Wi-Fi profile.
- Every action is in the audit log (`classroom.action.*`).

## Registry values

**Policies → Registry values** sets values in `HKEY_LOCAL_MACHINE` on the PCs the policy is assigned to (text or number). The agent writes them as SYSTEM, so only school managers and admins (`registry.write`) can create, change or assign them.

- **What is refused:** other hives than HKLM, SMP's own keys (`SOFTWARE\SMP`, the `SMPAgent`, `Tcpip` and `Tcpip6` services) and the `SAM` and `SECURITY` hives, and the values SMP sets itself (browser DNS, proxy, bookmark bar and site lists; the lock's `HideFastUserSwitching`). Up to 100 values per policy.
- **Taking it back:** when the policy stops applying, or the agent is uninstalled, the old values come back (a value that did not exist is deleted), unless someone changed the value since. Keys are never deleted.
- **One winner per PC** (highest priority, then the most specific target): lists never merge, so put all of a PC's values in one policy.
- **No secrets:** teachers can read policies, and the audit log keeps the full value list.
- 1.1.x agents ignore these policies.

## Software

**Software.** In **Software deployment**, admins upload a program's installer (`.msi` or
`.exe`, kept on the server's `softwaredata` volume) with its silent-install arguments,
how to recognise it as installed, how to remove it and whether to restart afterwards,
then assign it to the whole school, a building, a room or one computer. The PCs install it by
themselves (a few download at once, so a 100 Mbps network isn't flooded) and SMP shows
each computer's state; teachers see their rooms'. Only a "remove" assignment uninstalls.
