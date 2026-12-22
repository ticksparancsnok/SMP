// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Thin fetch wrapper for /api/v1. Auth is the HttpOnly session cookie set by
// /auth/login, so there is no token handling here.
import { t, tOr, type Params } from '../i18n'
import { noteServerDate } from '../serverClock'

export class ApiError extends Error {
  constructor(
    public status: number,
    public detail: unknown,
    /** Stable error code from the server (smp/core/errors.py), translated by the UI. */
    public code: string | null = null,
    public params: Params = {},
  ) {
    super(typeof detail === 'string' ? detail : `HTTP ${status}`)
  }
}

type Query = Record<string, string | number | boolean | null | undefined | string[]>

let onUnauthorized: () => void = () => {}
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}
let onPasswordChangeRequired: () => void = () => {}
export function setPasswordChangeHandler(fn: () => void) {
  onPasswordChangeRequired = fn
}

// ---------------------------------------------------------------- activity

/** The server ends a session nobody used for a while (SMP_SESSION_IDLE_MINUTES). A request made
 *  when nobody has touched the page for a minute (a page refreshing itself, the classroom
 *  keep-alive) says it is a background one, so a page left open on a signed-in PC doesn't keep
 *  the session alive. Loading the page counts as using it. */
export const BACKGROUND_HEADER = 'x-smp-background'
const ACTIVE_MS = 60_000
let lastActivity = Date.now()
for (const ev of ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'scroll']) {
  window.addEventListener(ev, () => (lastActivity = Date.now()), { capture: true, passive: true })
}

interface Options {
  query?: Query
  body?: unknown // JSON-encoded
  file?: Blob // sent as-is (uploads)
  fileType?: string
}

async function send(method: string, path: string, opts: Options = {}): Promise<Response> {
  const url = new URL('/api/v1' + path, window.location.origin)
  for (const [k, v] of Object.entries(opts.query ?? {})) {
    if (v === undefined || v === null || v === '') continue
    for (const item of Array.isArray(v) ? v : [v]) url.searchParams.append(k, String(item))
  }
  const headers: Record<string, string> = {}
  if (Date.now() - lastActivity > ACTIVE_MS) headers[BACKGROUND_HEADER] = '1'
  let body: BodyInit | undefined
  if (opts.file) {
    headers['content-type'] = opts.fileType || opts.file.type || 'application/octet-stream'
    body = opts.file
  } else if (opts.body !== undefined) {
    headers['content-type'] = 'application/json'
    body = JSON.stringify(opts.body)
  }
  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    cache: 'no-store', // always live data (dashboard polling, lists after edits)
    headers,
    body,
    keepalive: method === 'DELETE', // a delete sent as the page closes still arrives
  })
  noteServerDate(res.headers.get('date'))
  if (!res.ok) throw failure(path, res.status, res.statusText, await res.text().catch(() => ''))
  return res
}

/** The calls whose 401 isn't "the session is gone": the login form's (a wrong password,
 *  shown on the form) and /auth/me's, which loadSession() turns into "not signed in"
 *  itself (the router guard then opens the login page, keeping the address asked for).
 *  Any other 401, /auth/password and /auth/preferences included, means the session
 *  expired or was revoked: back to the login page. */
const OWN_401 = new Set(['/auth/login', '/auth/me'])

/** The ApiError for a failed response (fetch or XMLHttpRequest), after the global
 *  reactions: signed out -> login page, password reset meanwhile -> change it. */
function failure(path: string, status: number, statusText: string, text: string): ApiError {
  if (status === 401 && !OWN_401.has(path)) onUnauthorized()
  let detail: unknown = statusText
  let code: string | null = null
  let params: Params = {}
  try {
    const body = JSON.parse(text)
    detail = body.detail
    if (typeof body.code === 'string') code = body.code
    if (body.params && typeof body.params === 'object') params = body.params
  } catch {
    // Not JSON: an error page of the proxy (nginx) in front of the server, not the server's answer.
    if (status === 429) detail = t('error.rate_limited')
    else if (status === 502 || status === 503 || status === 504) detail = t('error.unavailable')
  }
  // Safety net: an admin reset this user's password while they were using the app.
  if (status === 403 && (code === 'auth.password_change_required' || detail === 'password change required'))
    onPasswordChangeRequired()
  return new ApiError(status, detail, code, params)
}

/** POST (or PUT) a file and report how much of it went out (0..1). fetch() can't tell upload
 *  progress, XMLHttpRequest can; errors are the same ApiErrors as everywhere else. */
function uploadWithProgress<T>(
  path: string,
  file: Blob,
  fileType: string,
  onProgress: (sent: number) => void,
  method: 'POST' | 'PUT' = 'POST',
): Promise<T> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open(method, new URL('/api/v1' + path, window.location.origin))
    xhr.withCredentials = true
    xhr.setRequestHeader('content-type', fileType || file.type || 'application/octet-stream')
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) onProgress(e.loaded / e.total)
    }
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress(1)
        try {
          resolve((xhr.status === 204 ? undefined : JSON.parse(xhr.responseText)) as T)
        } catch (e) {
          reject(e)
        }
      } else reject(failure(path, xhr.status, xhr.statusText, xhr.responseText))
    }
    xhr.onerror = () => reject(new ApiError(0, t('error.network')))
    xhr.send(file)
  })
}

async function request<T>(method: string, path: string, opts: Options = {}): Promise<T> {
  const res = await send(method, path, opts)
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

/** GET a file and hand it to the browser as a download (keeps cookie auth and error handling). */
async function download(path: string, query?: Query, fallbackName = 'download'): Promise<void> {
  const res = await send('GET', path, { query })
  const disposition = res.headers.get('content-disposition') ?? ''
  const name = /filename="?([^";]+)"?/.exec(disposition)?.[1] ?? fallbackName
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

export const api = {
  get: <T>(path: string, query?: Query) => request<T>('GET', path, { query }),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, { body: body ?? {} }),
  put: <T>(path: string, body: unknown) => request<T>('PUT', path, { body }),
  patch: <T>(path: string, body: unknown) => request<T>('PATCH', path, { body }),
  del: (path: string) => request<void>('DELETE', path),
  upload: <T>(path: string, file: Blob, fileType: string, query?: Query) =>
    request<T>('POST', path, { file, fileType, query }),
  uploadWithProgress,
  download,
}

// ---------------------------------------------------------------- error text

interface FieldError {
  loc?: (string | number)[]
  msg?: string
}

/** The text to show for an API error, in the current UI language: the translation of
 *  its code if we have one, otherwise a generic message by status (plus the server's
 *  English detail where that helps). */
function describe(e: ApiError): string {
  const { status, detail } = e
  const text = typeof detail === 'string' ? detail : ''
  if (e.code) {
    const translated = tOr(`code.${e.code}`, '', e.params)
    if (translated) return translated
  }
  if (Array.isArray(detail)) {
    // FastAPI / pydantic validation errors
    return (detail as FieldError[])
      .map((e) => {
        const field = (e.loc ?? []).filter((p) => p !== 'body').join('.')
        return field ? `${field}: ${e.msg}` : (e.msg ?? '')
      })
      .join('; ')
  }
  switch (status) {
    case 401:
      return text || t('error.not_signed_in')
    case 403:
      return t('error.forbidden', { detail: text })
    case 404:
      return text || t('error.not_found')
    case 409:
      return t('error.conflict')
    default:
      return text || t('error.generic', { status })
  }
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return describe(e)
  if (e instanceof Error) return e.message
  return String(e)
}
