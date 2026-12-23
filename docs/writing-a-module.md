# Writing a module

A module is one feature of the server: its tables, its API, its permissions and its page in the web UI.
Some also drive a capability in the PC agent.

Modules are compiled in. You add a Python package and list it once; nothing is loaded at run time.

The running example is **short links** (`server/smp/modules/shortlinks/`), the smallest real module. Copy it.

## What is in a module

```
server/smp/modules/shortlinks/
  __init__.py   the manifest: a Module subclass that declares everything
  models.py     database tables, named <module>_<thing>
  api.py        FastAPI routers (login required, and public)
server/smp/migrations/versions/   one migration per schema change (all modules share it)
server/tests/test_shortlinks.py   tests
WEBUI/src/views/ShortlinksView.vue   the page
WEBUI/src/i18n/en.ts, hu.ts          its texts
```

Only the agent side lives elsewhere: `agent/smp-agent/src/capabilities/` (step 11).

## 1. Create the manifest

The manifest says what the module is. The server reads it to build the menu, the settings page, the permission list and the API docs.

```python
# server/smp/modules/shortlinks/__init__.py
from fastapi import APIRouter
from pydantic import BaseModel, Field

from smp.core.module import EventSubject, Module, Permission, UiRoute, Widget


class ShortlinksSettings(BaseModel):           # the school's settings for this module
    default_expiry_days: int | None = Field(None, ge=1, description="Applied when the creator sets no expiry")
    max_links_per_user: int = Field(200, ge=1)


class ShortlinksModule(Module):
    name = "shortlinks"                         # lower case, 2-32 chars; prefix of every permission, event and table
    feature = "shortlinks"                      # the Modules page can switch it off (step 9); leave out = always on
    title = "Short links"                       # English; the UI translates it (step 10)
    description = "Short links with expiry and per-teacher ownership"

    permissions = (
        Permission("shortlinks.links.create", "Create and manage own short links", ("teacher",), org_wide=True),
        Permission("shortlinks.links.manage_all", "Manage everyone's short links", ("unit_manager",)),
    )
    ui_routes = (UiRoute("/shortlinks", "Short links", "🔗", "shortlinks.links.create", "services"),)
    events = (
        EventSubject("shortlinks.link.created", "A short link was created"),
        EventSubject("shortlinks.link.deleted", "A short link was deleted"),
    )
    settings_model = ShortlinksSettings

    def router(self) -> APIRouter:              # mounted at /api/v1/shortlinks
        from smp.modules.shortlinks.api import router
        return router

    def public_router(self) -> APIRouter:       # mounted at the site root, no login (/s/{code})
        from smp.modules.shortlinks.api import public_router
        return public_router


# Import the tables when the package is imported, so Alembic sees them.
from smp.modules.shortlinks import models  # noqa: E402, F401
```

What the registry refuses at start-up:

- a `name` that is not `[a-z][a-z0-9_]{1,31}`, or used twice
- a permission code or event subject that does not start with `<name>.`
- a permission code used twice

Everything in the manifest is optional except `name` and `title`. The rest of this guide adds the parts one by one.

## 2. Register it

Add it to `all_modules()` in `server/smp/modules/__init__.py`:

```python
from smp.modules.shortlinks import ShortlinksModule

def all_modules() -> list[Module]:
    return [CoreModule(), ShortlinksModule(), ...]
```

- `SMP_ENABLED_MODULES` (comma list, empty = all) can leave modules out of one install. `core` is always on.
- `smp modules` lists which features the school has on. It does not list code.
- Alembic, `smp openapi` and the tests all call `all_modules()`, so no other list needs the name.

## 3. Add a table and a migration

```python
# models.py
import uuid

from sqlalchemy import ForeignKey, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from smp.core.db import Base, OrgScoped, Timestamps, UUIDPk

class ShortLink(UUIDPk, Timestamps, OrgScoped, Base):
    __tablename__ = "shortlinks_links"      # module name first
    __table_args__ = (UniqueConstraint("org_id", "code"),)

    code: Mapped[str] = mapped_column(String(64))
    owner_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), index=True)
    ...
```

- `UUIDPk` gives `id`, `Timestamps` gives `created_at` / `updated_at`.
- `OrgScoped` adds `org_id`. Use it on every table. (`organization` is the model's name for the school: one per install.)
- Point at core tables with a foreign key: `users.id`, `rooms.id`, `devices.id`, `buildings.id`.

Then make the migration. All modules share one history in `server/smp/migrations/versions/`.

```sh
cd server                                      # SMP_DATABASE_URL must be set (server/README.md)
smp migrate                                    # the database must be at the current head first
alembic revision --autogenerate -m "notes: notes table" --rev-id 0056_notes
```

1. **Read the generated file.** Autogenerate misses renames and data changes, and `downgrade()` must work too.
2. Revision ids look like `NNNN_name` and are at most 32 characters. Take the next number.
3. Rename the file to `<date>_NNNN_name.py`, like the others (`20261215_0052_drop_units.py`).
4. `alembic heads` must show **one** head. If two branches meet, add a merge migration (see `0051_merge_leave_retry_files`).

The tests build their database with `alembic upgrade head`, so a missing migration fails them.

## 4. Add routes and permissions

A route asks for a permission with `require(...)`. The handler gets a `Ctx`: the database session, the caller (`ctx.principal`) and the helpers below.

```python
# api.py
from fastapi import APIRouter, Depends
from smp.core.context import Ctx, require

router = APIRouter()

CREATE = "shortlinks.links.create"

@router.get("/links", response_model=list[LinkOut])   # simplified; the real one also has ?all=true
async def list_links(ctx: Ctx = Depends(require(CREATE))):
    stmt = ctx.select(ShortLink).order_by(ShortLink.created_at.desc())
    stmt = stmt.where(ShortLink.owner_id == ctx.principal.id)
    return list((await ctx.db.execute(stmt)).scalars())
```

Rules:

- **Query with `ctx.select(Model)` and `await ctx.get(Model, id)`.** They filter by the school. `ctx.get` answers 404 for a missing row. A raw `select()` must add `Model.org_id == ctx.org_id`.
- **Commit yourself** with `await ctx.commit()`. Nothing commits on its own.
- **Never trust the client's ids.** Load the row through `ctx`, then check who owns it (`_own_link` in `shortlinks/api.py`).

### Permission kinds

A role can be given for the whole school, one building or one room. The kind of a permission says how that scope applies:

| Kind | Flag | Use it for | Room-scoped role | Building-scoped role |
|---|---|---|---|---|
| room | `room_scoped=True` | things in a room: screens, devices | that room | every room of the building |
| school | `org_wide=True` | school-wide data: block lists, own links | everywhere | everywhere |
| building | neither | admin powers: users, rooms, policies | the room's building | that building only |

- **Not sure? Leave both flags off.** A manager of one building then can not reach other buildings by accident.
- `self_only=True` (with `org_wide`) marks a permission that reaches only the holder's own data (`files.own`).

### Default roles

Give the **lowest** role that should have it. Roles inherit (`server/smp/core/roles.py`):

| Role | Also gets the defaults of |
|---|---|
| `teacher` | - |
| `manager` | teacher |
| `unit_manager` | manager (the school's own manager) |
| `admin` | everything, always |

- `("teacher",)` means teachers, managers, school managers and admins.
- No default role means admin only. Never list `admin`.
- `student` gets nothing unless you list it. Think twice.
- `guest` (a shared account for domain PCs) has no permissions and no web login.

### Routes for rooms and buildings

A room or building permission needs `any_room=True` (a grant in some room or building is enough to get in). Then check per object and filter lists:

```python
@router.get("/things")
async def list_things(ctx: Ctx = Depends(require("mymod.things.read", any_room=True))):
    stmt = ctx.select(Thing).order_by(Thing.name)
    if (rooms := ctx.principal.rooms_with("mymod.things.read")) is not None:   # None = everywhere
        stmt = stmt.where(Thing.room_id.in_(rooms))
    return list((await ctx.db.execute(stmt)).scalars())

# one object: ctx.check("mymod.things.write", room_id=thing.room_id)   (or building_id=...)
```

- `buildings_with(perm)` works the same for building-level permissions.
- When a thing moves, check the old and the new place.
- Hide objects outside the caller's scope with 404, not 403.
- A forgotten filter leaks one building's data to another. Test it (step 12).

## 5. Audit, events and errors

```python
ctx.audit("shortlinks.link.create", link, {"code": code, "target_url": link.target_url})
ctx.emit("shortlinks.link.created", {"id": str(link.id), "code": code})
await ctx.commit()
```

- **`ctx.audit(action, target, details)`**: one row in the audit log. Call it for every change a person would ask about later ("who deleted this?"). It is saved with your commit.
- **Buildings in the log.** The entry records which buildings it is about, so their managers can read it. It takes them from `target` (a `Building`, or an object with `building_id` or `room_id`). Pass `building_ids=[...]` when the target has none, or when two buildings are involved.
- **`ctx.emit(subject, payload)`**: an event for other modules. It is sent after the commit succeeds. List the subject in the manifest `events`.
- **`AppError`** is the error a user can see. It carries an English message, a stable code and the values in the message:

```python
from smp.core.errors import AppError

raise AppError(409, "shortlinks.limit_reached", "link limit reached", max=settings.max_links_per_user)
```

The answer is `{"detail": "<English>", "code": "...", "params": {"max": 200}}`. The UI shows the translation of `code` and falls back to `detail`. Codes are part of the API: never rename one.

## 6. Add settings

`settings_model` is a pydantic model with defaults. The Settings page builds its form from the model, so there is no UI code.

```python
settings: ShortlinksSettings = await ctx.settings("shortlinks")  # type: ignore[assignment]
if owned >= settings.max_links_per_user: ...
```

- Admins and anyone with `core.settings.write` can edit them (`PUT /api/v1/modules/<name>/settings`). A body with a few fields keeps the others.
- `settings_permission = "dns.settings.manage"` also lets holders of one of your own permissions edit just your settings.
- Override `validate_settings(db, org_id, body)` for checks that need the database. Raise `AppError(422, ...)`.
- Add `Field(description=...)`: the form shows it as help text.

## 7. Add policies (only if the module needs them)

A policy is rules that an admin assigns to a school, building, room, group or device. The policy `kind` is the module name.

```python
class DnsListPolicy(BaseModel):          # validates Policy.data where kind == "dns"
    ...

class DnsModule(Module):
    policy_model = DnsListPolicy
```

- The Policies page offers the kind and builds a form when the fields are simple (booleans, numbers, strings, string choices, lists of strings). Otherwise it shows JSON.
- Read the winning policy of a PC: `await effective_policies(ctx.db, ctx.org_id, device=d, kinds={"dns"})` (from `smp.core.policy`). It returns `{kind: EffectivePolicy}`, with the data in `.policy.data`.
- `policy_permission = "<module>.<permission>"` (optional) is an extra school-wide permission needed to create, change, delete, assign or unassign policies of the kind; use it when a policy runs as SYSTEM on the PCs.
- Override `check_assignment(...)` to refuse an assignment that would break another feature.
- Optional help text: i18n key `policies.kind_help.<kind>`.

## 8. Show a card on the home page

Override `dashboard(ctx)` and return `Widget`s. The page asks every module for every signed-in user, so return only what the caller may see.

```python
async def dashboard(self, ctx) -> list[Widget]:
    if not ctx.principal.can("shortlinks.links.create"):
        return []
    n, clicks = ...   # query, only the caller's rows
    return [Widget(id="shortlinks.mine", title="My short links", value=n,
                   hint=f"{clicks} click" + ("" if clicks == 1 else "s"), data={"clicks": int(clicks)},
                   icon="🔗", link="/shortlinks", order=70)]
```

- Use `can_anywhere(perm)` to decide whether to show it, and `rooms_with` / `buildings_with` to limit the numbers.
- Put the numbers behind `hint` in `data`, so the UI can rebuild the hint in the user's language.
- A module that fails only loses its own cards.

## 9. Let the school switch it off (optional)

Set `feature = "<name>"`. The **Modules** page then has a switch for it. Modules with the same `feature` switch together. Without `feature` a module is always on.

You write no code for the switch. While it is off the platform:

- answers 404 `module.disabled` on all your routes, before login
- takes your permissions away from everyone (API tokens too)
- hides you from the menu, the home page, settings and the policy list
- stops your policies from applying (the rows stay)
- keeps your data

Optional class attributes and hooks (`server/smp/core/module.py`):

| Name | Use |
|---|---|
| `requires = ("directory",)` | Modules that must be on before this one can be |
| `always_open = ("/status",)` | Path endings that still answer while off |
| `feature_available(db, org)` | A short English reason why it can not be switched on, or `None` |
| `toggle_check(db, org, enabled)` | Runs before each switch. Raise `AppError` to refuse |
| `agent_config_off(db, device)` | Agent config while off (a section that tells the PC to tidy up), else `None` |

Code outside a request (loops, event handlers) must test the switch itself: `module_on(registry, org, "name")` from `smp.core.orgs`. In a handler: `await ctx.module_on("name")`.

React to a switch by subscribing to `core.modules.changed` (payload `{"org_id", "feature"}`) in `subscribe(bus)`. Treat it as a hint and read the state again from the database. How the switch works: [architecture.md](architecture.md).

## 10. Add the web UI page

The menu entry appears on its own from `ui_routes`. A `section` of `"services"` (default), `"admin"`, `"account"` or `"overview"` sets the menu group. To give the entry a page:

1. **Regenerate the API types** (the CI fails when they are stale):
   ```sh
   (cd server && smp openapi -o ../WEBUI/openapi.json) && (cd WEBUI && npm run gen:api)
   ```
2. **Add a type alias** in `WEBUI/src/api/types.ts`: `export type ShortLink = S['LinkOut']`.
3. **Add the view** `WEBUI/src/views/ShortlinksView.vue`. It shows load, create and error handling with `api.get/post/patch` from `src/api/client.ts` and `errorText(e)`. Use `can()` / `canAnywhere()` from `src/session.ts` to hide buttons. The server still checks everything.
4. **Add the route** in `WEBUI/src/router.ts`:
   ```ts
   { path: '/shortlinks', component: () => import('./views/ShortlinksView.vue'), meta: { perm: 'shortlinks.links.create' } },
   ```
5. **Add the texts** (below).
6. Check: `cd WEBUI && npm run typecheck && npm test`.

### Translations

The server speaks English only. The UI is Hungarian (default) or English. Write every UI string as `t('shortlinks.some_key')` and add the key to **both** `WEBUI/src/i18n/en.ts` and `hu.ts` (`npm run typecheck` fails when `hu.ts` misses one).

Text the server sends is translated by a key built from its id. Without the key the UI shows the server's English.

| Server text | Key |
|---|---|
| menu entry (`UiRoute` title) | `nav./shortlinks` |
| `Module.title` | `module.shortlinks` |
| permission description | `perm.shortlinks.links.create` |
| widget title, hint | `widget.shortlinks.mine`, `widget.shortlinks.mine.hint` (gets `Widget.data`) |
| `AppError` code | `code.shortlinks.limit_reached` (gets `params`) |
| settings field, help | `settings.shortlinks.max_links_per_user`, `settings.shortlinks.max_links_per_user.help` |
| audit action | `audit.action.shortlinks.link.create` |

More: [WEBUI/readme.md](../WEBUI/readme.md).

## 11. Add an agent capability (only if PCs must do something)

PCs do not use tokens: every request is signed with the PC's own key. The server sends each PC a config; each capability reads one section of it.

1. **Server: return your section** from the module. It goes out with every config change, so keep it small, and return the same answer for the same state:
   ```python
   async def agent_config(self, db, device) -> dict | None:
       return {"active": True, "interval_s": 5}    # arrives as config["<module name>"]
   ```
   Return `None` for "nothing". When what you return changes, publish `agent.config.changed` (`ctx.emit`, or `bus.publish(Event(...))` outside a request). Waiting agents then fetch the config at once. The `core.policy.changed`, `core.settings.changed`, `core.device.*`, `core.room.*` and `core.building.*` events do the same.
2. **Server: endpoints the agent calls** start with `device, body = await authenticate_agent(request)` (`smp.modules.agent.api`). It rejects unsigned, unknown and replayed requests, and returns the device and the raw body.
3. **Agent: add the capability** in `agent/smp-agent/src/capabilities/`: a type that implements the `Capability` trait (`agent/smp-agent/src/core/capability.rs`) and an entry in `capabilities::all()`. Steps: [agent.md](agent.md), "Adding a capability".

A section that disappears makes the capability stop and undo what it changed. That is why most modules need no agent code to be switched off.

Worked example: the `classroom` module (`agent_config` in `server/smp/modules/classroom/__init__.py`) and `capabilities/screen`.

**A change to the agent protocol, the endpoints or the auth can break PCs that are already installed.** Keep old agents working, and ask before changing any of it.

## 12. Write tests

Add `server/tests/test_<module>.py`. Fixtures from `tests/conftest.py` (the database is emptied before every test):

| Fixture | What you get |
|---|---|
| `admin` | a client signed in as the admin |
| `anon` | a client that is not signed in |
| `login_as(app, admin, "name", [{"role": "teacher"}])` | a signed-in user made through the API |
| `login_scoped(app, "name", [{"role": "manager", "building_id": b}])` | the same with any scope, made directly in the database |
| `make_building("A", rooms=["a1"])` | `(building id, [room ids])` |

```python
from tests.conftest import login_as

L = "/api/v1/shortlinks/links"

async def test_teacher_makes_and_deletes_a_link(app, admin, anon):
    async with login_as(app, admin, "t-links", [{"role": "teacher"}]) as t:
        r = await t.post(L, json={"target_url": "https://a.example/1", "code": "mine1"})
        assert r.status_code == 201, r.text
        assert (await anon.get("/s/mine1")).status_code == 302
        assert (await t.delete(f"{L}/{r.json()['id']}")).status_code == 204
```

Test these:

- the allowed role works, a role without the permission gets 403 (a student), anonymous gets 401
- for building or room permissions: a manager of the building, a manager of **another** building (sees and changes nothing), a school manager, a teacher in one room
- every error code you raise
- `test_access_sweep.py` already calls every route as anonymous and as a student, and `test_openapi.py` checks `WEBUI/openapi.json`. A new route that forgets its permission fails there.

Run (database first, from the repository root):

```sh
docker compose -f docker-compose.yml -f docker-compose.dev-db.yml up -d db
cd server
pytest -n 0 tests/test_shortlinks.py       # one file, in order
ruff check smp tests
mypy ..                                    # the whole repository
```

More: [server/README.md](../server/README.md).

## Checklist before a pull request

- [ ] Names start with `<module>.`: permissions, events, audit actions, error codes. Tables start with `<module>_`.
- [ ] Listed in `all_modules()`.
- [ ] Migration read by a human, one `alembic heads`, `downgrade()` works.
- [ ] Every table has `OrgScoped`, every query goes through `ctx`.
- [ ] Every route has `require(...)`. Room and building routes filter and check per object.
- [ ] Every change is audited. User-visible errors are `AppError`.
- [ ] `openapi.json` and `schema.d.ts` regenerated.
- [ ] Every UI string, permission, menu entry, widget, error code, setting and audit action has a key in both `en.ts` and `hu.ts`.
- [ ] Tests: allowed, forbidden, other building. `pytest`, `ruff`, `mypy` and `npm run typecheck` pass.
- [ ] Agent compatibility kept (old agents still work).

## Read more

- [architecture.md](architecture.md): data model, roles and scopes, policies, events, the feature switches.
- [agent.md](agent.md): the PC agent and its capabilities.
- [security.md](security.md): what the platform protects and how.
