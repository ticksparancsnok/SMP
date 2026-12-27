# SMP web UI

Vue 3 + TypeScript + Vite. It uses the original SMP layout and stylesheet (`src/assets/main-style.css`); additions are in `src/assets/app.css`.

## Development

Start the API server first (see `../server/README.md`, port 8000), then:

```sh
npm install
npm run dev          # http://localhost:5173, proxies /api and /s/ to :8000
```

Set `SMP_API=http://host:port` to proxy to another server. The proxy gives the browser one origin, so the session cookie and the CSRF check work without CORS.

## After backend API changes

```sh
(cd ../server && smp openapi -o ../WEBUI/openapi.json)
npm run gen:api      # regenerates src/api/schema.d.ts
npm run typecheck    # shows every place that no longer matches the API
npm test             # component tests (vitest, jsdom): src/**/*.test.ts
```

## Build

`npm run build` typechecks and writes `dist/`. The server Docker image runs it and serves the result.

The UI version is not in `package.json`. `vite.config.ts` reads `[WEBUI]` from `../Version.toml` and compiles it in as `__SMP_WEBUI_VERSION__` (declared in `src/env.d.ts`). The Versions page shows it next to the other components' versions.

## Layout

```
src/
  api/client.ts      fetch wrapper (cookie auth, error messages)
  api/types.ts       friendly aliases for the generated OpenAPI types
  session.ts         current user, can()/canInBuilding()/canAnywhere(), menu from module manifests
  router.ts          routes + permission guard
  App.vue            shell: sidebar, mobile top bar
  views/             one file per page
  components/        Modal, Pager, UserDialog, SchemaForm (settings forms from JSON schema)
  notify.ts          toasts, Undo and the confirm question
  format.ts          labels and the date/time format
```

## Shared pieces

Use these instead of the browser's own:

| Need | Use |
|---|---|
| A date or time field | `DateTimeField.vue`, not `<input type="date">`. It follows **Account -> Date and time**, whatever the browser's language. |
| Showing a date or time | `fmtDay`, `fmtClock`, `fmtDate`, `fmtTime` in `format.ts` |
| A password field | `PasswordInput.vue` (has the show/hide eye) |
| "Saved", "Removed - Undo" | `toast()`, `saved()`, `undoable()` in `notify.ts` (shown by `Notices.vue`) |
| Search anywhere | `SearchPalette.vue`, opened with Ctrl+K |

The UI can be installed as an app from the browser menu (`public/manifest.json` and the icons next to it).

## Themes

- Dark (default), light or high contrast, switched with the toggle next to HU | EN.
- Saved in this browser only (`localStorage`, `src/theme.ts`).
- The colours are CSS variables in `src/assets/main-style.css`, one block per theme. Use the variables, not fixed colours.

## Phones

- Below 860 px the sidebar is a drawer under a top bar.
- Below 600 px a `<table class="stack">` shows each row as its own card:
  - the first cell is the card's title;
  - every other cell needs a `data-label` (the column name);
  - `<td class="actions">` is the card's button row.
- Below 600 px dialogs fill the screen; the buttons in `.modal-foot` stay visible.
- On touch screens (`pointer: coarse`) buttons, fields and links are at least 44 px.
- Rules: `src/assets/app.css` ("phones" section and `table.stack`). New pages need no CSS of their own for this.

## Languages (HU / EN)

- Hungarian (default) or English, switched with the HU | EN toggle (login page, password-change page, sidebar).
- The choice is saved on the account (`PATCH /auth/preferences`, `src/session.ts`) and in `localStorage` for the login page. The API itself is English-only.
- `src/i18n/index.ts`: `t(key, params)`, `tOr(key, fallback, params)`, the reactive `locale`.
- `src/i18n/en.ts` is the reference. `hu.ts` needs exactly the same keys (`npm run typecheck` fails otherwise).
- A message is a string with `{param}` placeholders, or a function when the wording depends on the values.
- Server text is translated by stable keys (menu titles by route path, dashboard cards by widget id, errors by `code`) and falls back to the server's English. Key list: "Translations" in `../docs/writing-a-module.md`.
- User `.xlsx` downloads send `lang`, so the headers match the UI (Name | Username | Class or Név | Felhasználónév | Osztály). Import accepts either.

## DNS blocklist page

`/dns` needs `dns.blocklist.read`. It has a Blocklist and an Allowlist tab. The allowlist is checked first, then the blocklist; everything else is allowed. Public suffixes (com, hu, co.uk, ...) can't go on either list. Entries the allowlist overrides show as "not applied".

With `dns.blocklist.write` a user can:

- add or delete entries,
- import a hosts file: upload (progress bar), server check, preview (new / already listed / skipped), confirm. Saving and sending to the sinkhole show progress too and finish on the server if the dialog closes.

The upload is the raw file, sent with `api.uploadWithProgress()` (XMLHttpRequest, because fetch can't report upload progress). The server normalizes, filters loopback/system entries and removes duplicates.

The frontend never sends `addedBy`. The server sets it:

- manual entry: `ctx.principal.name`,
- API-token call without a user: `token:<token name>`,
- hosts import: `imported by: <username>`.

## My files page

- `/files` needs `files.own` (students, teachers and up, not guests). It is the user's own cloud folder (server module `files`); the agent keeps the same files in Documents\SMP on the PCs.
- The server lists a folder only when it is new or empty, so `src/files.ts` builds the tree from the paths (names compare case-insensitively, as on Windows).
- Uploads are the raw file (`PUT /files/content`, `api.uploadWithProgress(..., 'PUT')`), one at a time, checked against `max_file_bytes` first.
- Each upload names the version it replaces (`base`: its sha256, or `new`). A file of the same name, or a 409 `files.conflict` (changed meanwhile, for example on a PC), asks Replace / Keep both ("name (2).ext") / Skip.
