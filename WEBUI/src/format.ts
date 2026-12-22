// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Labels and formatting. Everything here follows the selected UI language, so these
// are functions (called during render) rather than constant tables.
import { reactive } from 'vue'
import { intlLocale, locale, t, tOr, type Locale, type Params } from './i18n'
import { serverNow } from './serverClock'

/** Roles, most powerful first. */
export const ROLES = ['admin', 'unit_manager', 'manager', 'teacher', 'student', 'guest'] as const
export type RoleName = (typeof ROLES)[number]
export const roleLabel = (role: string | null | undefined) => tOr(`role.${role}`, role ?? '')

export type ScopeKind = 'org' | 'building' | 'room'

/** The role table, mirroring server/smp/core/roles.py (the server is authoritative; the
 *  UI uses this to offer only what the server will accept).
 *  - scopes: where the role may be assigned (org = the whole school)
 *  - grants: the roles a holder may give to others (inside their own scope)
 *  - managesTokens: holders may create API tokens, so losing the role (at school scope)
 *    deletes the tokens they made (server/smp/core/api/users.py) */
export const ROLE_TABLE: Record<
  RoleName,
  { scopes: readonly ScopeKind[]; grants: readonly RoleName[]; managesTokens: boolean }
> = {
  admin: { scopes: ['org'], grants: ['admin', 'unit_manager', 'manager', 'teacher', 'student', 'guest'], managesTokens: true },
  unit_manager: { scopes: ['org'], grants: ['manager', 'teacher', 'student', 'guest'], managesTokens: true },
  manager: { scopes: ['building'], grants: ['teacher', 'student'], managesTokens: false },
  teacher: { scopes: ['org', 'building', 'room'], grants: [], managesTokens: false },
  student: { scopes: ['org', 'building'], grants: [], managesTokens: false },
  guest: { scopes: ['org'], grants: [], managesTokens: false },
}

/** Roles that may be class teachers of a group (they include the teacher's powers). */
export const TEACHING_ROLES = ['teacher', 'manager', 'unit_manager'] as const

/** Where a role assignment applies, as text: the building's or room's name, '' for the
 *  whole school or a name we can't look up (the person may not be allowed to list it). */
export function roleScopeName(
  r: { room_id?: string | null; building_id?: string | null },
  buildings: { id: string; name: string }[],
  rooms: { id: string; name: string; building?: string | null }[],
): string {
  if (r.room_id) return rooms.some((x) => x.id === r.room_id) ? (roomLabels(rooms).get(r.room_id) ?? '') : ''
  if (r.building_id) return buildings.find((x) => x.id === r.building_id)?.name ?? ''
  return ''
}

/** What two names are the same by, as the server compares class names (server/smp/core/inputs.py name_key): case and
 *  accent form ignored. */
export const nameKey = (name: string) => name.normalize('NFKC').toLowerCase().trim()

/** Two buildings may each have a room or a class of the same name. The label of each item, by id: its name, and
 *  where that name repeats among `items`, its place too ("Lab 1 (Main)"). `place`: the item's building(s), '' for
 *  none (it keeps the plain name). */
export function placeLabels<T extends { id: string; name: string }>(
  items: readonly T[],
  place: (item: T) => string,
): Map<string, string> {
  const seen = new Map<string, number>()
  for (const x of items) seen.set(nameKey(x.name), (seen.get(nameKey(x.name)) ?? 0) + 1)
  return new Map(
    items.map((x) => {
      const where = (seen.get(nameKey(x.name)) ?? 0) > 1 ? place(x) : ''
      return [x.id, where ? `${x.name} (${where})` : x.name]
    }),
  )
}

/** Rooms (GET /rooms: `building` is the building's name, '' for none) labelled for a list or a picker. */
export const roomLabels = (rooms: readonly { id: string; name: string; building?: string | null }[]) =>
  placeLabels(rooms, (r) => r.building ?? '')

/** Groups (GET /groups) labelled for a list or a picker, their buildings named from `buildings` (the ones the caller
 *  may read; a school-wide group has none). */
export function groupLabels(
  groups: readonly { id: string; name: string; building_ids?: readonly string[] }[],
  buildings: readonly { id: string; name: string }[],
): Map<string, string> {
  const names = new Map(buildings.map((b) => [b.id, b.name]))
  return placeLabels(groups, (g) =>
    (g.building_ids ?? [])
      .map((id) => names.get(id))
      .filter((n): n is string => !!n)
      .sort((a, b) => a.localeCompare(b))
      .join(', '),
  )
}

const DEVICE_STATUS_CLASS: Record<string, string> = { pending: 'warning', active: 'ok', retired: 'closed' }
export const deviceStatusLabel = (s: string) => tOr(`device_status.${s}`, s)
export const deviceStatusClass = (s: string) => DEVICE_STATUS_CLASS[s] ?? ''

export const GROUP_KINDS = ['class', 'staff', 'custom'] as const
export const groupKindLabel = (kind: string) => tOr(`group_kind.${kind}`, kind)

export const TARGET_TYPES = ['org', 'building', 'room', 'group', 'device', 'user'] as const
export const targetTypeLabel = (type: string) => tOr(`target.${type}`, type)
/** The modules' policies apply to computers (room, building), never to whoever is logged in: the server refuses
 *  group and user targets for these kinds (core/api/policies.py COMPUTER_KINDS; keep them equal). */
export const COMPUTER_KINDS: readonly string[] = ['dns', 'agentdns', 'classroom', 'tunnel', 'domainjoin', 'registry']
/** Does an assignment of this kind to this target type reach any computer? */
export const targetApplies = (kind: string | undefined, type: string) =>
  !(kind && COMPUTER_KINDS.includes(kind) && (type === 'group' || type === 'user'))

/** Monday = 0 … Sunday = 6, as in schedule windows. */
export const DAY_INDEXES = [0, 1, 2, 3, 4, 5, 6] as const
export const dayLabel = (d: number) => tOr(`day.${d}`, String(d))

/** An agent key fingerprint as people compare it: the first 80 bits, "3F2A-91C4-...". */
export function fmtFingerprint(fp: string | null | undefined): string {
  if (!fp) return '–'
  const head = fp.slice(0, 20).toUpperCase()
  return head.match(/.{1,4}/g)!.join('-')
}

/** A module's title in the UI language (falls back to the manifest's English title). */
export const moduleTitle = (m: { name: string; title: string }) => tOr(`module.${m.name}`, m.title)

export type DateFormat = 'ymd' | 'dmy' | 'mdy'
export type TimeFormat = '24h' | '12h'

/** The account's date and time choice (session.ts fills it from the preferences; defaults: 2026-12-22, 14:05). */
export const clock = reactive({ date: 'ymd' as DateFormat, time: '24h' as TimeFormat })

const pad = (n: number) => String(n).padStart(2, '0')
const DAY_RE = /^(\d{4})-(\d{2})-(\d{2})/
const CLOCK_RE = /^(\d{2}):(\d{2})(?::(\d{2}))?$/

/** A day by the chosen order: 2026-12-22, 22.12.2026 or 12/22/2026. A string is 'YYYY-MM-DD'; a Date is read in local time. */
export function fmtDay(d: Date | string): string {
  let y: string, m: string, day: string
  if (typeof d === 'string') {
    const p = DAY_RE.exec(d)
    if (!p) return d
    ;[, y, m, day] = p
  } else {
    ;[y, m, day] = [String(d.getFullYear()), pad(d.getMonth() + 1), pad(d.getDate())]
  }
  return clock.date === 'dmy' ? `${day}.${m}.${y}` : clock.date === 'mdy' ? `${m}/${day}/${y}` : `${y}-${m}-${day}`
}

/** A time of day by the chosen hours: 14:05 or 02:05 PM (AM/PM stay literal in every language). A string is 'HH:MM'. */
export function fmtClock(d: Date | string, seconds = false): string {
  let h: number, min: string, sec: string
  if (typeof d === 'string') {
    const p = CLOCK_RE.exec(d)
    if (!p) return d
    ;[h, min, sec] = [Number(p[1]), p[2], p[3] ?? '00']
  } else {
    ;[h, min, sec] = [d.getHours(), pad(d.getMinutes()), pad(d.getSeconds())]
  }
  const tail = seconds ? `:${sec}` : ''
  if (clock.time === '24h') return `${pad(h)}:${min}${tail}`
  return `${pad(h % 12 || 12)}:${min}${tail} ${h < 12 ? 'AM' : 'PM'}`
}

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '–'
  const d = new Date(iso)
  return `${fmtDay(d)} ${fmtClock(d)}`
}

/** 'YYYY-MM-DD' for text typed in the chosen order (any of . / - as separator), or null when it is not a real day. */
export function parseDay(text: string): string | null {
  const p = /^(\d{1,4})\s*[-./]\s*(\d{1,2})\s*[-./]\s*(\d{1,4})\.?$/.exec(text.trim())
  if (!p) return null
  const [a, b, c] = [Number(p[1]), Number(p[2]), Number(p[3])]
  const [y, m, d] = clock.date === 'dmy' ? [c, b, a] : clock.date === 'mdy' ? [c, a, b] : [a, b, c]
  const yearText = clock.date === 'ymd' ? p[1] : p[3]
  if (yearText.length !== 4) return null
  const dt = new Date(y, m - 1, d)
  if (dt.getFullYear() !== y || dt.getMonth() !== m - 1 || dt.getDate() !== d) return null
  return `${String(y).padStart(4, '0')}-${pad(m)}-${pad(d)}`
}

/** 'HH:MM' for typed text: 14:05, 14.05, 1405, 2:05 pm, 2pm, 12 am. Null when it is not a time. */
export function parseClock(text: string): string | null {
  const p = /^(\d{1,2})(?:\s*[:.]?\s*(\d{2}))?(?:\s*([ap])\.?m?\.?)?$/i.exec(text.trim())
  if (!p) return null
  let h = Number(p[1])
  const min = Number(p[2] ?? 0)
  const ampm = p[3]?.toLowerCase()
  if (min > 59) return null
  if (ampm) {
    if (h < 1 || h > 12) return null
    h = (h % 12) + (ampm === 'p' ? 12 : 0)
  } else if (h > 23) return null
  return `${pad(h)}:${pad(min)}`
}

/** A readable name of an audit action (core.auth.password_change -> "Password changed"); the raw code when untranslated. */
export const auditActionLabel = (code: string) =>
  // domainjoin.<state> comes straight from the PC's report: the Devices page's wording for that state
  tOr(`audit.action.${code}`, code.startsWith('domainjoin.') ? tOr(`devices.join.${code.slice(11)}`, code) : code)

/** A size for people, in the UI language: 0 B, 512 B, 1.5 KB, 23 MB (1 KB = 1024 bytes, like Windows). */
export function fmtBytes(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = Math.max(0, bytes)
  let i = 0
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024
    i++
  }
  const digits = i === 0 || value >= 100 ? 0 : 1
  return `${value.toLocaleString(intlLocale(), { maximumFractionDigits: digits })} ${units[i]}`
}

export const fmtTime = (d: Date): string => fmtClock(d, true)

const rtfCache = new Map<Locale, Intl.RelativeTimeFormat>()
function rtf(): Intl.RelativeTimeFormat {
  let f = rtfCache.get(locale.value)
  if (!f) rtfCache.set(locale.value, (f = new Intl.RelativeTimeFormat(locale.value, { numeric: 'auto' })))
  return f
}

export function fmtRelative(iso: string | null | undefined): string {
  if (!iso) return t('time.never')
  const sec = (new Date(iso).getTime() - serverNow()) / 1000
  const abs = Math.abs(sec)
  if (abs < 60) return rtf().format(Math.round(sec), 'second')
  if (abs < 3600) return rtf().format(Math.round(sec / 60), 'minute')
  if (abs < 86400) return rtf().format(Math.round(sec / 3600), 'hour')
  return rtf().format(Math.round(sec / 86400), 'day')
}

/** Online = the agent reported within 90 s (same window as smp/core/dashboard.py), by the server's clock. */
export function isOnline(lastSeen: string | null | undefined): boolean {
  return !!lastSeen && serverNow() - new Date(lastSeen).getTime() < 90 * 1000
}

/** ISO string -> value for <input type="datetime-local"> (local time). */
export function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** <input type="datetime-local"> value -> ISO string with timezone, or null. */
export function fromLocalInput(v: string): string | null {
  return v ? new Date(v).toISOString() : null
}

export function describeWindows(windows: { days?: number[]; start?: string; end?: string }[]): string {
  return windows
    .map((w) => `${(w.days ?? []).map(dayLabel).join(',')} ${fmtClock(w.start ?? '')}–${fmtClock(w.end ?? '')}`)
    .join(' · ')
}

/** A notice the server attaches to a successful answer ({code, message, params}), in the UI language;
 *  the server's English message when the code has no translation. */
export const warningText = (w: { code: string; message: string; params?: Params }) =>
  tOr(`code.${w.code}`, w.message, w.params ?? {})

/** Mirrors server/smp/core/passwords.py (the server is authoritative). */
export const passwordRules = () => t('password.rules')
