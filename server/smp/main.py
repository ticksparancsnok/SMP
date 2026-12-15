# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)  # ruff: ignore[missing-copyright-notice, undocumented-public-module]
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

import asyncio
import logging
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal, TypedDict

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from smp import __version__
from smp.core import db, features
from smp.core.config import get_settings
from smp.core.context import Ctx, get_ctx, module_gate
from smp.core.errors import AppError
from smp.core.events import EventBus, InProcessEventBus
from smp.core.identity import LocalIdentityProvider
from smp.core.inputs import reject_nul
from smp.core.models import Role
from smp.core.module import ModuleRegistry
from smp.core.security import SecretKeyMissing
from smp.core.throttle import LoginThrottle, domain_safe_limits, seed_throttle_from_audit
from smp.modules import build_registry


# Needed at runtime, not only by type checkers: FastAPI reads the /healthz return type,
# and the lifespan's annotation is evaluated when create_app() defines it.
class Healthz(TypedDict):  # ruff: ignore[undocumented-public-class]
    status: Literal["ok"]
    version: str

logger = logging.getLogger("smp")

# /api/docs: Swagger UI from jsDelivr at an exact version, each file checked by the browser against its hash
# (Subresource Integrity): a file changed on the CDN is refused instead of running with an admin's session. To
# update: the version here and in nginx/snippets/portal.conf (its CSP), and the hashes (docs/operations.md, "Pinned
# versions").
SWAGGER_UI_URL = "https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.36.0/"
SWAGGER_UI_SRI = {
    "swagger-ui-bundle.js": "sha384-fUpRgC19yPykTqzdrUbdAg8NTiu16NEKf9U12J+IJWCg8/1mEI8f2+PEIz60Wyd+",
    "swagger-ui.css": "sha384-z/AtSaOHGn5MJ5auAHXUypohywlIWLBZo1jeGmhdpVIbCnFhxAH92cwdV41oyINc",
}
READYZ_TIMEOUT_S = 3.0


def swagger_ui_page(openapi_url: str, title: str) -> HTMLResponse:
    """FastAPI's Swagger UI page with the pinned files and their integrity hashes (no third-party favicon)."""
    js, css = SWAGGER_UI_URL + "swagger-ui-bundle.js", SWAGGER_UI_URL + "swagger-ui.css"
    page = get_swagger_ui_html(openapi_url=openapi_url, title=title, swagger_js_url=js, swagger_css_url=css,
                               swagger_favicon_url="data:,")
    html = bytes(page.body).decode()
    for attr, url, name in (("src", js, "swagger-ui-bundle.js"), ("href", css, "swagger-ui.css")):
        tag = f'{attr}="{url}"'
        if html.count(tag) != 1:  # FastAPI changed its page: never serve the files unchecked
            raise RuntimeError(f"/api/docs: can't add the integrity hash for {name}")
        html = html.replace(tag, f'{tag} integrity="{SWAGGER_UI_SRI[name]}" crossorigin="anonymous"')
    return HTMLResponse(html)

# SQLSTATE classes that mean "the database can't serve now", not "this statement is wrong": connection
# exceptions (08), operator intervention such as a shutdown or a start in progress (57P), and insufficient
# resources (53: disk full, out of memory, too many connections).
_DB_DOWN_SQLSTATES = ("08", "57P", "53")


def _db_down(exc: DBAPIError) -> bool:
    """A database error that is an outage (lost or refused connection, shutdown, full disk), not a bug."""
    if exc.connection_invalidated or isinstance(exc, (InterfaceError, OperationalError)):
        return True
    return str(getattr(exc.orig, "sqlstate", None) or "").startswith(_DB_DOWN_SQLSTATES)


def _sqlstate(exc: DBAPIError) -> str:
    return str(getattr(exc.orig, "sqlstate", None) or "")


def _bad_input(exc: DBAPIError) -> bool:
    """A value the database can't take (SQLSTATE class 22: too long for its column, a NUL character, a number or
    a date out of range), or a NOT NULL or CHECK constraint it breaks: the request's fault, so a 422, not a 500."""
    return _sqlstate(exc).startswith("22") or _sqlstate(exc) in ("23502", "23514")


def _invalid_input() -> JSONResponse:
    err = AppError(422, "input.invalid", "a value is missing, too long, out of range or contains characters that can't be stored")
    return JSONResponse(err.body(), status_code=422)


def _raised_by_database_driver(exc: BaseException) -> bool:
    """An OSError (refused connection, unknown host, timeout) that came out of the database driver or the
    connection pool: asyncpg reports a failed connect as a plain OSError, not as a database error."""
    tb = exc.__traceback__
    while tb is not None:
        if str(tb.tb_frame.f_globals.get("__name__", "")).startswith(("asyncpg", "sqlalchemy")):
            return True
        tb = tb.tb_next
    return False


# Requests every PC makes all the time (the heartbeat long-poll, DNS over HTTPS, the classroom pictures): their
# successful answers are left out of uvicorn's access log, which would otherwise grow by gigabytes a day with a
# thousand PCs (nginx's access log leaves them out too). Failed ones (status 400 and up) are still written.
_QUIET_PATHS = (
    "/api/v1/agent/heartbeat",
    "/api/v1/agentdns/agent/query",
    "/api/v1/classroom/frames",
    "/api/v1/classroom/agent/remote/",
)


class _QuietAgentPolls(logging.Filter):
    """For the `uvicorn.access` logger: drops the successful requests to _QUIET_PATHS."""

    def filter(self, record: logging.LogRecord) -> bool:  # ruff: ignore[undocumented-public-method]
        args = record.args
        if isinstance(args, tuple) and len(args) == 5:  # (client, method, path with query, HTTP version, status)
            path, code = args[2], args[4]
            if isinstance(code, int) and code < 400 and str(path).startswith(_QUIET_PATHS):
                return False
        return True


class _OutageLog:
    """One warning line per `every` seconds while the database is unavailable, instead of a traceback per
    request: during an outage every request of every PC fails the same way, and the log would fill the disk."""

    def __init__(self, every: float = 60.0) -> None:
        self.every = every
        self._last = -every
        self._skipped = 0

    def __call__(self, exc: BaseException) -> None:
        now = time.monotonic()
        if now - self._last < self.every:
            self._skipped += 1
            return
        cause = exc.orig if isinstance(exc, DBAPIError) and exc.orig is not None else exc
        text = (str(cause).splitlines() or [""])[0][:200]
        more = f" ({self._skipped} more since the last message)" if self._skipped else ""
        logger.warning("database unavailable: %s: %s%s", type(cause).__name__, text, more)
        self._last, self._skipped = now, 0


class _NoStore:
    """ASGI middleware: `Cache-Control: no-store` on the API's JSON answers and its .xlsx exports (user lists, login
    slips with one-time passwords), so neither the browser's cache nor a proxy keeps a copy of personal data. Not for
    other downloads (agent installers, software packages, the UI's files), nor where a route set its own header."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not str(scope.get("path", "")).startswith("/api/"):
            await self.app(scope, receive, send)
            return
        xlsx = str(scope.get("path", "")).endswith(".xlsx")

        async def send_no_store(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                kind = headers.get("content-type", "")
                if "cache-control" not in headers and (kind.startswith("application/json") or xlsx):
                    headers["cache-control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_no_store)


def create_app(  # ruff: ignore[complex-structure, undocumented-public-function]
    registry: ModuleRegistry | None = None, bus: EventBus | None = None
) -> FastAPI:
    settings = get_settings()
    registry = registry or build_registry(settings.enabled_module_names())
    bus = bus or InProcessEventBus()

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncGenerator[None]:
        # Fail at startup, not on the first user import hours later.
        if problem := settings.secret_key_problem():
            msg = f"refusing to start: {problem}. See .env.example."
            raise RuntimeError(msg)

        db.init_engine()

        async with db.sessionmaker()() as session:
            seeded = await seed_throttle_from_audit(app.state.login_throttle, session)  # ruff: ignore[line-too-long]
        if seeded:
            logger.info("login throttle restored from %d recent audit entries", seeded)  # ruff: ignore[line-too-long]

        for m in registry:
            await m.startup()
        # The CLI switches features from another process: this one announces those on its bus.
        switch_watch = asyncio.create_task(features.watch(registry, bus), name="feature-switch-watch")
        logger.info("SMP %s started with modules: %s", __version__, ", ".join(m.name for m in registry))  # ruff: ignore[line-too-long]

        try:
            yield
        finally:
            switch_watch.cancel()
            await asyncio.gather(switch_watch, return_exceptions=True)
            for m in reversed(list(registry)):
                await m.shutdown()
            if isinstance(bus, InProcessEventBus):
                await bus.drain()
            await db.dispose_engine()

    # The interactive docs and the schema are served below, for admins only.
    app: FastAPI = FastAPI(
        title="SMP",
        version=__version__,
        lifespan=_lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        description=" SMP - School Management Project: https://github.com/ticksparancsnok/SMP",
        license_info={"name": "AGPL-3.0-or-later", "identifier": "AGPL-3.0-or-later"},  # ruff: ignore[line-too-long]
        # A NUL character can't be stored: refused (422) before any handler runs, see smp/core/inputs.py.
        dependencies=[Depends(reject_nul)],
    )
    app.state.registry = registry
    app.state.bus = bus
    access_log = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, _QuietAgentPolls) for f in access_log.filters):
        access_log.addFilter(_QuietAgentPolls())
    max_failures, lockout = settings.login_max_failures, float(settings.login_lockout_seconds)
    if any(m.name == "directory" for m in registry):  # domain logins: SMP has to lock a name before the domain does
        max_failures, lockout = domain_safe_limits(
            max_failures, lockout, settings.ad_lockout_threshold, settings.ad_lockout_minutes
        )
    app.state.login_throttle = LoginThrottle(
        max_failures=max_failures,
        lockout_seconds=lockout,
        lockout_max_seconds=max(float(settings.login_lockout_max_seconds), lockout),  # the cap never shortens a lockout
        ip_per_minute=settings.login_ip_attempts_per_minute,
    )

    app.add_middleware(_NoStore)

    providers = {LocalIdentityProvider.source: LocalIdentityProvider()}
    for m in registry:
        m.subscribe(bus)
        for p in m.identity_providers():
            providers[p.source] = p  # pyright: ignore[reportArgumentType]
        # A module the school can switch off answers 404 `module.disabled` while it is off, before anything else.
        gate = [Depends(module_gate(m.name, m.always_open))] if m.feature else []
        if r := m.router():
            # Core routes live directly under /api/v1, module routes under /api/v1/<name>.  # ruff: ignore[line-too-long]
            prefix = "/api/v1" if m.name == "core" else f"/api/v1/{m.name}"
            app.include_router(r, prefix=prefix, tags=None if m.name == "core" else [m.name], dependencies=gate)  # ruff: ignore[line-too-long]
        if pr := m.public_router():
            app.include_router(pr, tags=[f"{m.name} (public)"], dependencies=gate)
    app.state.identity_providers = providers

    if origins := [o.strip() for o in settings.cors_origins.split(",") if o.strip()]:  # ruff: ignore[line-too-long]
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"]
        )

    @app.exception_handler(AppError)
    async def app_error(request: Request, exc: AppError) -> JSONResponse:  # ruff: ignore[unused-async, unused-function-argument]
        # English `detail` plus a `code` the UI translates (see smp/core/errors.py).  # ruff: ignore[line-too-long]
        return JSONResponse(exc.body(), status_code=exc.status_code, headers=exc.headers)  # ruff: ignore[line-too-long]

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:  # ruff: ignore[unused-async, unused-function-argument]
        # FastAPI's own 422, without the `input` it echoes by default: that would send a rejected password (too
        # short, too long) back in the response, where browser tools, proxies and error reporters can keep it.
        errors = [{k: v for k, v in e.items() if k != "input"} for e in exc.errors()]
        return JSONResponse({"detail": jsonable_encoder(errors)}, status_code=422)

    @app.exception_handler(IntegrityError)
    async def integrity_error(request: Request, exc: IntegrityError) -> JSONResponse:  # ruff: ignore[line-too-long, unused-async, unused-function-argument]
        # Unique violations (duplicate username, room name, ...) and rows referenced or gone meanwhile -> 409 instead
        # of 500. A NOT NULL or CHECK violation is a value the request may not send (an explicit null): 422.
        if _bad_input(exc):
            return _invalid_input()
        return JSONResponse(AppError(409, "conflict", "conflict with existing data").body(), status_code=409)  # ruff: ignore[line-too-long]

    # The database is down, restarting or full: one 503 `db.unavailable` (the UI says so, agents retry later) and
    # a rate-limited log line, instead of a bare 500 with a traceback per request. A value the database can't take
    # is a 422 `input.invalid` (_bad_input); other database errors stay 500s.
    outage_log = _OutageLog()

    def db_unavailable(exc: BaseException) -> JSONResponse:
        outage_log(exc)
        err = AppError(503, "db.unavailable", "the database is not available right now; try again in a minute")
        return JSONResponse(err.body(), status_code=503)

    @app.exception_handler(DBAPIError)
    async def database_error(request: Request, exc: DBAPIError) -> JSONResponse:  # ruff: ignore[unused-async, unused-function-argument]
        if _bad_input(exc):
            return _invalid_input()
        if not _db_down(exc):
            raise exc
        return db_unavailable(exc)

    @app.exception_handler(PoolTimeoutError)
    async def database_busy(request: Request, exc: PoolTimeoutError) -> JSONResponse:  # ruff: ignore[unused-async, unused-function-argument]
        return db_unavailable(exc)  # no connection free in the pool within its timeout

    @app.exception_handler(OSError)
    async def connection_error(request: Request, exc: OSError) -> JSONResponse:  # ruff: ignore[unused-async, unused-function-argument]
        if not _raised_by_database_driver(exc):
            raise exc
        return db_unavailable(exc)

    @app.exception_handler(SecretKeyMissing)
    async def secret_key_missing(request: Request, exc: SecretKeyMissing) -> JSONResponse:  # ruff: ignore[line-too-long, unused-async, unused-function-argument]
        err = AppError(
            503,
            "otp.secret_key_missing",
            "server is not configured for one-time passwords: set SMP_SECRET_KEY"  # ruff: ignore[line-too-long]
            )
        return JSONResponse(err.body(), status_code=503)

    # /healthz: the process answers (Docker's healthcheck: a database outage must not restart the server).
    # /readyz: it can also serve requests, i.e. the database answers (for monitoring and uptime checks).
    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> Healthz:
        return {"status": "ok", "version": __version__}

    @app.get("/readyz", include_in_schema=False)
    async def readyz() -> JSONResponse:
        try:
            async with asyncio.timeout(READYZ_TIMEOUT_S), db.sessionmaker()() as s:
                await s.execute(text("SELECT 1"))
        except Exception as e:  # noqa: BLE001 - any failure means "not ready"; the reason is only logged
            logger.warning("readyz: the database doesn't answer: %s", e.__class__.__name__)
            return JSONResponse({"status": "unavailable", "version": __version__}, status_code=503)
        return JSONResponse({"status": "ok", "version": __version__})

    # API documentation: a map of every endpoint and parameter, so admins only
    # (a signed-in user with the admin role; API tokens don't qualify).
    # The web UI's types come from `smp openapi`,
    # which doesn't need these routes.
    async def admin_user(ctx: Annotated[Ctx, Depends(get_ctx)]) -> Ctx:  # ruff: ignore[unused-async]
        p = ctx.principal
        if p is None or p.kind != "user" or not any(r.role == Role.ADMIN and r.room_id is None and r.building_id is None for r in p.roles):  # ruff: ignore[line-too-long]
            raise AppError(
                status.HTTP_403_FORBIDDEN,
                "docs.admin_only",
                "the API documentation is for administrators only"
            )
        return ctx

    @app.get("/api/openapi.json", include_in_schema=False)
    async def openapi_schema(ctx: Annotated[Ctx, Depends(admin_user)]) -> JSONResponse:  # ruff: ignore[line-too-long, unused-function-argument]
        return JSONResponse(app.openapi())

    @app.get("/api/docs", include_in_schema=False)
    async def api_docs(ctx: Annotated[Ctx, Depends(admin_user)]) -> HTMLResponse:  # ruff: ignore[line-too-long, unused-function-argument]
        return swagger_ui_page(openapi_url="/api/openapi.json", title="SMP API")

    if settings.ui_dir:
        _mount_ui(app, Path(settings.ui_dir))

    return app


def _mount_ui(app: FastAPI, ui: Path) -> None:
    """Serve the built single-page app. Registered last so API and public module routes (e.g. /s/{code}) win; every other GET returns index.html."""  # ruff: ignore[line-too-long]
    index = ui / "index.html"

    if not index.is_file():
        logger.warning("SMP_UI_DIR=%s has no index.html; UI not served", ui)
        return

    if (ui / "assets").is_dir():
        app.mount(
            "/assets",
            StaticFiles(directory=ui / "assets"),
            name="ui-assets"
        )

    # favicon.ico etc.
    top_level = {f.name: f for f in ui.iterdir() if f.is_file()}

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str) -> FileResponse:
        if path.startswith("api/"):
            raise HTTPException(404, "not found")
        if path in top_level:
            return FileResponse(top_level[path])
        return FileResponse(index, headers={"cache-control": "no-cache"})
