<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Monitoring: the screens of one room's computers, or of several rooms at once.
//
// While this page is open and visible it "watches" the chosen rooms: it sends a keep-alive
// per room every few seconds (one session id for all), and only then do those rooms' PCs
// send screens (thumbnails; full size only for the one enlarged). Hidden tab / leaving the
// page stops watching at once, so PCs stop sending and the server drops the frames (it
// keeps none).
//
// Screen lock: teachers lock the chosen computers (the ticked ones, else all) with a message;
// the PCs show it with the school's logo and block keyboard and mouse until unlocked. Unlike
// watching, a lock stays when this page closes (it's stored on the server). Every right
// (lock, remote control, power, links, seating plan) is checked per room: a PC's buttons follow
// its own room.
//
// Power and links (components/PcActionsDialog.vue): shut down, restart, sign out, open a link on
// the ticked computers (else all shown).
//
// Remote control (🖱): one PC's screen live, with mouse and keyboard, in its own view
// (components/RemoteControl.vue); it ends when that view closes. Not on a phone.
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { ApiError, api, errorText } from '../api/client'
import type {
  ActionOut,
  ClassroomLayout,
  ClassroomRoom,
  ClassroomRoomView,
  FrameInfo,
  LockOut,
  ScreenDevice,
  SetLayoutView,
  WatchDevice,
  WatchOut,
} from '../api/types'
import Modal from '../components/Modal.vue'
import PcActionsDialog, { type ActionKind } from '../components/PcActionsDialog.vue'
import RemoteControl from '../components/RemoteControl.vue'
import RoomAllowedSites from '../components/RoomAllowedSites.vue'
import { fmtRelative, fmtTime, roomLabels } from '../format'
import { createFrameLoader } from '../frameLoader'
import { t } from '../i18n'
import { can, hasModule, savePreferences, session as account } from '../session'
import { serverNow } from '../serverClock'
import { TILE_MAX, TILE_MIN, fitTileWidth } from '../tileFit'

const MAX_ROOMS = 10 // what the combined seating plan accepts (GET /classroom/layouts)
const ROOMS_KEY = 'smp.classroom.rooms'

const serverRooms = ref<ClassroomRoom[]>([])
// The account's favourite rooms come first, then the server's order; ids of rooms that are gone are ignored.
const favourites = computed(() => account.me?.preferences.favourite_rooms ?? [])
const rooms = computed(() => {
  const fav = favourites.value
  return [...serverRooms.value.filter((r) => fav.includes(r.id)), ...serverRooms.value.filter((r) => !fav.includes(r.id))]
})
const canStar = computed(() => account.me?.kind === 'user')
function toggleFavourite(id: string) {
  const fav = favourites.value
  savePreferences({ favourite_rooms: fav.includes(id) ? fav.filter((x) => x !== id) : [...fav, id] })
}
// A teacher may have rooms of the same name in two buildings: such rooms are told apart by their building.
const roomLabel = computed(() => roomLabels(rooms.value))
const label = (id: string) => roomLabel.value.get(id) ?? rooms.value.find((r) => r.id === id)?.name ?? ''

/** The rooms shown, as remembered: a JSON list; the single room of earlier versions is the list of one. */
function storedRooms(): string[] {
  try {
    const list: unknown = JSON.parse(localStorageGet(ROOMS_KEY) ?? 'null')
    if (Array.isArray(list)) return list.filter((x): x is string => typeof x === 'string')
  } catch {
    /* damaged: start over */
  }
  const old = localStorageGet('smp.classroom.room')
  return old ? [old] : []
}
const selected = ref<string[]>(storedRooms())
const several = ref(selected.value.length > 1) // the "Several rooms" switch: a click adds or removes a room
const views = ref<Record<string, ClassroomRoomView>>({}) // by room id
const setLayout = ref<SetLayoutView | null>(null) // the combined plan, when several rooms are shown
const statuses = ref<Record<string, WatchOut>>({}) // the last keep-alive answer of each room
const error = ref('')
const actionError = ref('') // of an action or a load: the keep-alive clears `error` every few seconds, this one stays
// A short message that isn't an error (remote control on a phone, an action's result), shown as a toast at the
// bottom of the screen: the tile just tapped can be far below the top of the page. It goes away by itself.
const notice = ref<{ text: string; ok: boolean; at: string } | null>(null)
let noticeTimer: number | undefined
function say(text: string, ok: boolean) {
  window.clearTimeout(noticeTimer)
  notice.value = { text, ok, at: fmtTime(new Date()) } // the time tells two equal answers apart
  noticeTimer = window.setTimeout(() => (notice.value = null), 10000)
}
const enlarged = ref<ScreenDevice | null>(null)
const allowedOpen = ref(false)
const session = crypto.randomUUID()
let timer: number | undefined
const watching = new Set<string>() // rooms we told the server we watch
let wanted = new Set<string>() // rooms the current keep-alive loop is for (empty once stopped)
let generation = 0 // bumped by every tick/stop: only the newest keep-alive loop continues
let loadGeneration = 0 // bumped by every load: only the newest answer is used
// Set when the page is left. Loading the rooms is awaited before the first keep-alive,
// so a tick can still be started after that: it must not watch the rooms again.
let unmounted = false

function localStorageGet(key: string): string | null {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

// What every PC has been told, by device id (the keep-alive answers carry who is logged in, what is locked now...).
const live = computed(() => Object.fromEntries(Object.values(statuses.value).flatMap((s) => s.devices.map((d) => [d.id, d]))))
// Monitoring is "off" only when it is off in every shown room; the rhythm is the first room's.
const status = computed(() => {
  const all = Object.values(statuses.value)
  const first = all[0]
  return first ? { ...first, enabled: all.some((s) => s.enabled) } : null
})

// ---------------------------------------------------------------- loading
async function loadRooms() {
  try {
    serverRooms.value = await api.get<ClassroomRoom[]>('/classroom/rooms')
    const ids = new Set(rooms.value.map((r) => r.id))
    const keep = selected.value.filter((id) => ids.has(id)).slice(0, MAX_ROOMS)
    const next = keep.length ? keep : rooms.value[0] ? [rooms.value[0].id] : []
    if (next.join() !== selected.value.join()) selected.value = next // the watcher loads them
  } catch (e) {
    error.value = errorText(e)
  }
}

/** The key of the combined plan: the room ids, sorted, so any order of picking finds the same plan. */
const setKey = computed(() => (selected.value.length > 1 ? [...selected.value].sort().join(',') : ''))
const layoutUrl = computed(() =>
  setKey.value ? `/classroom/layouts?rooms=${setKey.value}` : `/classroom/rooms/${selected.value[0]}/layout`,
)

async function loadViews() {
  const mine = ++loadGeneration
  views.value = {}
  setLayout.value = null
  statuses.value = {}
  picked.clear()
  clearThumbs()
  const ids = [...selected.value]
  if (!ids.length) return
  const key = setKey.value
  const answers = await Promise.allSettled([
    ...ids.map((id) => api.get<ClassroomRoomView>(`/classroom/rooms/${id}`)),
    ...(key ? [api.get<SetLayoutView>(`/classroom/layouts?rooms=${key}`)] : []),
  ])
  if (mine !== loadGeneration) return
  const failed = answers.find((a) => a.status === 'rejected')
  actionError.value = failed ? errorText((failed as PromiseRejectedResult).reason) : ''
  const found: Record<string, ClassroomRoomView> = {}
  ids.forEach((id, i) => {
    const a = answers[i]!
    if (a.status === 'fulfilled') found[id] = a.value as ClassroomRoomView
  })
  views.value = found
  if (key) {
    const a = answers[ids.length]!
    setLayout.value = a.status === 'fulfilled' ? (a.value as SetLayoutView) : { layout: { mode: 'auto', rows: 4, cols: 6, positions: {} }, can_edit: false }
  }
}

// ---------------------------------------------------------------- watching (keep-alive)
async function tick() {
  window.clearTimeout(timer)
  const mine = ++generation
  const ids = [...selected.value]
  if (unmounted || document.hidden || !ids.length) return
  wanted = new Set(ids)
  const detail = enlarged.value?.id ?? null
  const answers = await Promise.allSettled(
    ids.map((room) =>
      api.post<WatchOut>(`/classroom/rooms/${room}/watch`, {
        session,
        // only the enlarged PC's own room may be asked for its full-size screen
        detail_device_id: detail && deviceRoom.value.get(detail) === room ? detail : null,
      }),
    ),
  )
  if (mine !== generation) {
    // Stopped, or a newer tick started, while the requests were in flight. The server
    // now has a session for each answered room: if no loop watches that room any more
    // (page left, tab hidden, other rooms chosen), end it instead of leaving the
    // PCs uploading until it times out. A newer loop for the same room keeps it.
    answers.forEach((a, i) => {
      if (a.status !== 'fulfilled') return
      if (wanted.has(ids[i]!)) watching.add(ids[i]!)
      else sendStop(ids[i]!)
    })
    return
  }
  const next: Record<string, WatchOut> = {}
  answers.forEach((a, i) => {
    if (a.status !== 'fulfilled') return
    watching.add(ids[i]!)
    next[ids[i]!] = a.value
  })
  // A room whose request failed keeps its last answer: back to the page's first load, PCs that came later would lose
  // their tick, and with none left an action goes to every PC.
  for (const id of ids) if (!next[id] && statuses.value[id]) next[id] = statuses.value[id]
  statuses.value = next
  queueThumbs(Object.values(next).flatMap((s) => s.devices))
  const failure = answers.find((a) => a.status === 'rejected') as PromiseRejectedResult | undefined
  if (failure) {
    const e = failure.reason
    if (e instanceof ApiError && e.status === 404 && enlarged.value) {
      enlarged.value = null // the enlarged PC left the room: close it and carry on
      timer = window.setTimeout(tick, 0)
      return
    }
    error.value = errorText(e)
    if (e instanceof ApiError && e.code === 'module.disabled') {
      statuses.value = {} // Monitoring was switched off: no stale thumbnails, no "Live"
      clearThumbs()
      return
    }
  } else error.value = ''
  // Fast while a screen is enlarged; at most 5 s so the server keeps the session.
  const every = enlarged.value ? (status.value?.detail_interval_s ?? 2) : (status.value?.interval_s ?? 5)
  timer = window.setTimeout(tick, Math.min(Math.max(every, 1), 5) * 1000)
}

function stopWatching(keepalive = false) {
  window.clearTimeout(timer)
  generation++
  wanted = new Set()
  for (const room of watching) sendStop(room, keepalive)
  watching.clear()
}

function sendStop(room: string, keepalive = false) {
  const url = `/api/v1/classroom/rooms/${room}/watch?session=${encodeURIComponent(session)}`
  // keepalive: the request survives the page closing
  fetch(url, { method: 'DELETE', credentials: 'same-origin', keepalive }).catch(() => {})
}

function onVisibility() {
  if (document.hidden) stopWatching()
  else tick()
}
const onPageHide = () => stopWatching(true)

function remember(ids: string[]) {
  try {
    localStorage.setItem(ROOMS_KEY, JSON.stringify(ids))
    localStorage.removeItem('smp.classroom.room') // moved to the list
  } catch {
    /* not remembered */
  }
}

watch(selected, async (ids, old) => {
  if (old.length) stopWatching()
  remember(ids)
  enlarged.value = null
  editing.value = false
  skipped.value = unsupported.value = 0
  notice.value = null
  await loadViews()
  tick()
})

/** Show only this room, or (`add`) add it to the shown ones / take it away (at least one stays). */
function pickRoom(id: string, add: boolean) {
  const cur = selected.value
  let next: string[]
  if (!add) next = [id]
  else if (cur.includes(id)) next = cur.length > 1 ? cur.filter((x) => x !== id) : cur
  else next = cur.length < MAX_ROOMS ? [...cur, id] : cur
  if (next.join() === cur.join()) return
  selected.value = rooms.value.map((r) => r.id).filter((x) => next.includes(x)) // the order of the list
}
const onChip = (id: string, e: MouseEvent) => pickRoom(id, several.value || e.ctrlKey || e.metaKey)
const optionText = (r: ClassroomRoom) => t('classroom.room_option', { name: label(r.id), online: r.online, total: r.devices })

// Escape closes the viewer, unless the lock dialog opened over it is the one meant (its own Escape runs after this).
function onEscape(e: KeyboardEvent) {
  if (e.key === 'Escape' && enlarged.value && !lockTarget.value) closeEnlarged()
}

onMounted(async () => {
  window.addEventListener('keydown', onEscape)
  document.addEventListener('visibilitychange', onVisibility)
  window.addEventListener('pagehide', onPageHide)
  const stored = selected.value.join()
  await loadRooms() // may pick other rooms: then the selected watcher loads them
  if (selected.value.join() === stored) {
    if (selected.value.length) remember(selected.value)
    await loadViews()
    tick()
  }
})
onBeforeUnmount(() => {
  unmounted = true
  window.removeEventListener('keydown', onEscape)
  document.removeEventListener('visibilitychange', onVisibility)
  window.removeEventListener('pagehide', onPageHide)
  window.clearTimeout(noticeTimer)
  stopWatching()
  clearThumbs()
})

// ---------------------------------------------------------------- screens
const naturalSort = (a: ScreenDevice, b: ScreenDevice) =>
  a.hostname.localeCompare(b.hostname, undefined, { numeric: true, sensitivity: 'base' })

const ready = computed(() => selected.value.some((id) => views.value[id]))
// The keep-alive answer has a room's PCs as they are now (laptops that moved rooms, new names, who is
// logged in); the first load is only the starting point.
const roomRows = computed(() =>
  selected.value.flatMap((id) => {
    const view = views.value[id]
    return view ? [{ id, label: label(id) || view.name, view, devices: [...(statuses.value[id]?.devices ?? view.devices)].sort(naturalSort) }] : []
  }),
)
const devices = computed<ScreenDevice[]>(() => roomRows.value.flatMap((r) => r.devices).sort(naturalSort))
const deviceRoom = computed(() => new Map(roomRows.value.flatMap((r) => r.devices.map((d) => [d.id, r.id] as const))))
const viewOf = (d: ScreenDevice): ClassroomRoomView | undefined => views.value[deviceRoom.value.get(d.id) ?? '']
const many = computed(() => roomRows.value.length > 1)
const single = computed(() => (many.value ? null : (roomRows.value[0] ?? null)))

/** The saved plan of what is shown: the room's own, or the combined one of several rooms. */
const plan = computed<ClassroomLayout | null>(() => (many.value ? setLayout.value?.layout : single.value?.view.layout) ?? null)
const canEditLayout = computed(() => (many.value ? !!setLayout.value?.can_edit : !!single.value?.view.can_edit_layout))
const layout = computed<ClassroomLayout | null>(() => (editing.value ? draft : plan.value) ?? null)
const summaryText = computed(() => {
  const only = rooms.value.find((r) => r.id === selected.value[0])
  return selected.value.length === 1 && only ? optionText(only) : t('classroom.rooms_count', { count: selected.value.length })
})
const roomText = (d: ScreenDevice) => label(deviceRoom.value.get(d.id) ?? '')
const hasPlaced = computed(() => Object.keys(layout.value?.positions ?? {}).length > 0)
const lockView = computed(() => roomRows.value.find((r) => r.view.can_lock)?.view ?? roomRows.value[0]?.view)

function cellDevice(r: number, c: number): ScreenDevice | undefined {
  const positions = layout.value?.positions ?? {}
  const id = Object.keys(positions).find((k) => positions[k]![0] === r && positions[k]![1] === c)
  return id ? devices.value.find((d) => d.id === id) : undefined
}
const unplaced = computed(() => devices.value.filter((d) => !(d.id in (layout.value?.positions ?? {}))))


// "Online only" (#35): by name, hides offline PCs from the tile list, remembered per browser. The seating plan keeps
// every seat (it is the room's real layout; an offline seat is greyed), and editing always shows everything.
const onlineOnly = ref(localStorageGet('smp.classroom.online_only') === '1')
watch(onlineOnly, (on) => {
  try {
    localStorage.setItem('smp.classroom.online_only', on ? '1' : '0')
  } catch {
    /* private mode: just not remembered */
  }
})
const visible = (list: ScreenDevice[]) =>
  onlineOnly.value && !editing.value && layout.value?.mode === 'auto' ? list.filter(isOnline) : list

// Tile size: "fit" (the default) sizes the tiles so the shown PCs fill the free screen area; a number is the
// tile width in px (the slider). Remembered per browser.
function storedZoom(): 'fit' | number {
  const n = Number(localStorageGet('smp.classroom.zoom'))
  return n >= TILE_MIN && n <= TILE_MAX ? n : 'fit'
}
const zoom = ref<'fit' | number>(storedZoom())
watch(zoom, (z) => {
  try {
    localStorage.setItem('smp.classroom.zoom', String(z))
  } catch {
    /* private mode: just not remembered */
  }
})
const fitWidth = ref(280)
const tileWidth = computed(() => (zoom.value === 'fit' ? fitWidth.value : zoom.value))
const seatGrid = ref<HTMLElement | null>(null)
const screenGrid = ref<HTMLElement | null>(null)
const seatColumns = computed(() => `repeat(${layout.value?.cols ?? 1}, ${tileWidth.value}px)`)
// min(.., 100%): a tile wider than a phone screen shrinks to it. Fit uses exact widths: a stretched tile would be
// taller than the fit counted.
const tileColumns = computed(() => {
  const w = `min(${tileWidth.value}px, 100%)`
  return `repeat(auto-fill, ${zoom.value === 'fit' ? w : `minmax(${w}, 1fr)`})`
})

const shown = computed(() => (layout.value?.mode === 'grid' ? devices.value : visible(devices.value)))
// the by-name tiles, one list per room (with a heading each when several rooms are shown)
const listed = computed(() =>
  roomRows.value.map((r) => ({
    id: r.id,
    label: r.label,
    devices: visible(layout.value?.mode === 'auto' ? r.devices : r.devices.filter((d) => !(d.id in (layout.value?.positions ?? {})))),
  })),
)
// the tallest screen decides the tile height, so every tile fits
const fitRatio = computed(() => Math.min(16 / 9, ...shown.value.map((d) => aspectNumber(live.value[d.id]?.thumb))))
const fitKey = computed(() => {
  const l = layout.value
  return [l?.mode, l?.rows, l?.cols, shown.value.length, fitRatio.value, editing.value, !!unplaced.value.length, roomRows.value.length].join()
})
function aspectNumber(f: FrameInfo | null | undefined): number {
  return f && f.screen_width && f.screen_height ? f.screen_width / f.screen_height : 16 / 9
}

function refit() {
  const el = seatGrid.value ?? screenGrid.value
  const l = layout.value
  if (zoom.value !== 'fit' || !el || !l) return
  const top = el.getBoundingClientRect().top + window.scrollY
  // what the page keeps free under the grid: the grid's own margin and the page's bottom padding
  const free = parseFloat(getComputedStyle(el).marginBottom) + parseFloat(getComputedStyle(el.closest('main') ?? document.body).paddingBottom)
  // the name/user/button strip under each screen, as drawn (the buttons are taller on a touch screen)
  const strip = Math.max(0, ...[...el.querySelectorAll('figcaption')].map((c) => c.offsetHeight)) || 80
  const seats = l.mode === 'grid'
  // shortcut: the room headings of several rooms cost their height and one slot each; a group's partly
  // empty last row isn't counted, so a page may scroll a little. Fine until it bothers someone.
  const heads = seats ? [] : [...el.querySelectorAll<HTMLElement>('.room-head')]
  const headHeight = heads.reduce((sum, h) => sum + h.offsetHeight + 12, 0)
  fitWidth.value = fitTileWidth(
    seats ? l.rows * l.cols : shown.value.length + heads.length, el.clientWidth, window.innerHeight - top - free - 1 - headHeight,
    fitRatio.value, strip + 2, seats ? 10 : 12, seats ? l.cols : undefined,
  )
}
const resizeWatcher = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(refit)
watch([seatGrid, screenGrid], ([a, b], _old, onCleanup) => {
  const el = a ?? b
  if (!el || !resizeWatcher) return
  // the page around it too: the grid moves down when the toolbar above wraps or an alert appears
  const around = [el, el.parentElement ?? el]
  around.forEach((e) => resizeWatcher.observe(e))
  onCleanup(() => around.forEach((e) => resizeWatcher.unobserve(e)))
})
onMounted(() => window.addEventListener('resize', refit))
onBeforeUnmount(() => {
  window.removeEventListener('resize', refit)
  resizeWatcher?.disconnect()
})

function frameUrl(id: string, kind: 'thumb' | 'detail', f: FrameInfo): string {
  // the timestamp changes the URL only when a new frame arrived: no needless downloads
  return `/api/v1/classroom/devices/${id}/frame?kind=${kind}&t=${f.at}`
}

// Thumbnails are fetched by frameLoader.ts (a few at a time, retried when refused) and
// shown from memory: thumbs has each PC's last picture that arrived.
const thumbs = reactive<Record<string, string>>({}) // device id -> object URL
const requested = new Map<string, string>() // device id -> the frame URL last asked for
const loader = createFrameLoader((id, blob) => {
  if (thumbs[id]) URL.revokeObjectURL(thumbs[id])
  thumbs[id] = URL.createObjectURL(blob)
})

function queueThumbs(list: WatchDevice[]) {
  const here = new Set<string>()
  for (const d of list) {
    if (!d.thumb) continue
    here.add(d.id)
    const url = frameUrl(d.id, 'thumb', d.thumb)
    if (requested.get(d.id) === url) continue
    requested.set(d.id, url)
    loader.want(d.id, url)
  }
  for (const id of Object.keys(thumbs)) {
    if (here.has(id)) continue
    URL.revokeObjectURL(thumbs[id]!) // the PC sends no pictures any more
    delete thumbs[id]
    requested.delete(id)
  }
}

function clearThumbs() {
  loader.clear()
  requested.clear()
  for (const id of Object.keys(thumbs)) {
    URL.revokeObjectURL(thumbs[id]!)
    delete thumbs[id]
  }
}

/** The thumbnail to show: the PC still sends pictures, and one has arrived. */
function thumbOf(d: ScreenDevice): string | undefined {
  return live.value[d.id]?.thumb ? thumbs[d.id] : undefined
}

function aspect(f: FrameInfo | null | undefined): string {
  return f && f.screen_width && f.screen_height ? `${f.screen_width} / ${f.screen_height}` : '16 / 9'
}

function userOf(d: ScreenDevice): string | null {
  return (live.value[d.id] ?? d).user // null: nobody logged in, or the PC is off
}

function isOnline(d: ScreenDevice): boolean {
  return (live.value[d.id] ?? d).online
}

/** A staff member is logged in: no lock, picture or remote control for this PC. Wins over "locked". */
function isStaff(d: ScreenDevice): boolean {
  return (live.value[d.id] ?? d).staff_session && isOnline(d)
}

function isStale(f: FrameInfo): boolean {
  // age_s comes from the server: a wrong clock on this computer doesn't matter
  return f.age_s > Math.max(3 * (status.value?.interval_s ?? 5), 15)
}

// The viewer also works from the keyboard: Enter on a screen opens it with the focus on its ✕,
// Escape closes it and the focus goes back to that screen.
const viewerClose = ref<HTMLButtonElement | null>(null)
let viewerOpener: HTMLElement | null = null

function enlarge(d: ScreenDevice) {
  if (editing.value) return
  viewerOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null
  enlarged.value = d
  void nextTick(() => viewerClose.value?.focus())
  tick() // ask for the full-size screen right away
}

function closeEnlarged() {
  enlarged.value = null
  if (viewerOpener?.isConnected) viewerOpener.focus()
  viewerOpener = null
  tick()
}

// ---------------------------------------------------------------- ticked computers
// A tick on a tile selects it for lock, power and link actions; with none ticked those act on every shown PC.
const picked = reactive(new Set<string>())
/** Any action of the PC's own room can be done to it: it gets a tick box. */
function actionable(d: ScreenDevice): boolean {
  const v = viewOf(d)
  return !!v && (v.can_lock || v.can_power || v.can_open_url)
}
// Not only the shown ones: a ticked PC that "online only" hides stays ticked. Were it dropped, no tick would be left,
// and the action would go to every PC.
const chosen = computed(() => devices.value.filter((d) => picked.has(d.id)))
const actionableShown = computed(() => (editing.value ? [] : shown.value.filter(actionable)))
const allPicked = computed(() => actionableShown.value.length > 0 && actionableShown.value.every((d) => picked.has(d.id)))
function toggleAll() {
  if (allPicked.value) picked.clear()
  else actionableShown.value.forEach((d) => picked.add(d.id))
}
function togglePick(id: string) {
  if (!picked.delete(id)) picked.add(id)
}
watch(devices, (list) => {
  // PCs that left the shown rooms are no longer ticked
  const here = new Set(list.map((d) => d.id))
  for (const id of picked) if (!here.has(id)) picked.delete(id)
})

// ---------------------------------------------------------------- screen lock
type LockGroup = { room: string; ids: string[] | null } // ids null: the whole room
// Who the open dialog locks, settled when it opens: PCs that go off or leave meanwhile must not widen it to the whole
// room. `ticked`: the ticked PCs, none for whole rooms.
const lockTarget = ref<{ device: ScreenDevice | null; ticked: ScreenDevice[]; groups: LockGroup[] } | null>(null)
const lockMessage = ref('')
const lockError = ref('')
const lockBusy = ref(false)

function isLocked(d: ScreenDevice): boolean {
  return (live.value[d.id] ?? d).locked
}

/** What the PC's agent says its screen really shows: locked in SMP, but the PC's lock screen isn't up. */
function lockNotApplied(d: ScreenDevice): boolean {
  return isLocked(d) && !!(live.value[d.id] ?? d).lock_not_applied
}
/** The PC's screen is on a desktop of a program's own: the lock and the pictures don't reach it. */
function onForeignDesktop(d: ScreenDevice): boolean {
  return isOnline(d) && !!(live.value[d.id] ?? d).foreign_desktop
}
const notAppliedCount = computed(() => devices.value.filter((d) => lockNotApplied(d) && !isStaff(d)).length)
// A stored lock on a staff PC has no effect while the staff member is there: not counted.
const lockedCount = computed(() => devices.value.filter((d) => isLocked(d) && !isStaff(d)).length)
// for "Unlock", staff PCs included
const anyLocked = computed(() => (chosen.value.length ? chosen.value : devices.value).some(isLocked))
const skipped = ref(0) // PCs the last lock left alone because staff is logged in there
const unsupported = ref(0) // ...and because their agent can't lock the screen

function openLock(device: ScreenDevice | null) {
  skipped.value = unsupported.value = 0
  lockMessage.value = lockView.value?.lock_message ?? '' // the school's suggestion (settings)
  lockError.value = ''
  const ticked = device ? [device] : [...chosen.value]
  lockTarget.value = { device, ticked, groups: lockGroups(ticked) }
}

/** Who a lock goes to, per room (only rooms where the teacher may lock): these PCs, in the rooms they are in now;
 *  none given: every shown room (ids null). */
function lockGroups(pcs: ScreenDevice[]): LockGroup[] {
  if (pcs.length) {
    const byRoom = new Map<string, string[]>()
    for (const d of pcs) {
      const room = deviceRoom.value.get(d.id)
      if (room && views.value[room]?.can_lock) byRoom.set(room, [...(byRoom.get(room) ?? []), d.id])
    }
    return [...byRoom].map(([room, ids]) => ({ room, ids }))
  }
  return roomRows.value.filter((r) => r.view.can_lock && r.devices.length).map((r) => ({ room: r.id, ids: null }))
}

/** Show the server's answer at once, without waiting for the next keep-alive: only that room's PCs. */
function showLocked(room: string, out: LockOut) {
  const locked = new Set(out.locked)
  for (const d of [...(views.value[room]?.devices ?? []), ...(statuses.value[room]?.devices ?? [])]) d.locked = locked.has(d.id)
}

/** One request per room; the answers are added up. Returns the first failure, if any. */
async function runLock(kind: 'lock' | 'unlock', groups: LockGroup[]): Promise<unknown> {
  const answers = await Promise.allSettled(
    groups.map((g) =>
      api.post<LockOut>(`/classroom/rooms/${g.room}/${kind}`, {
        ...(kind === 'lock' ? { message: lockMessage.value } : {}),
        device_ids: g.ids,
      }),
    ),
  )
  let failure: unknown
  skipped.value = unsupported.value = 0
  answers.forEach((a, i) => {
    if (a.status === 'rejected') failure ??= a.reason
    else {
      showLocked(groups[i]!.room, a.value)
      skipped.value += a.value.skipped
      unsupported.value += a.value.unsupported
    }
  })
  return failure
}

async function lock() {
  if (!lockTarget.value) return
  const { ticked, groups } = lockTarget.value
  // A PC that left meanwhile must not stop the others. All of them left: the server says so.
  const now = ticked.length ? lockGroups(ticked) : []
  lockBusy.value = true
  const failure = await runLock('lock', now.length ? now : groups)
  lockBusy.value = false
  if (failure) lockError.value = errorText(failure)
  else lockTarget.value = null
}

async function unlock(device: ScreenDevice | null) {
  actionError.value = ''
  const failure = await runLock('unlock', lockGroups(device ? [device] : chosen.value))
  if (failure) actionError.value = errorText(failure)
}

function toggleLock(d: ScreenDevice) {
  if (isLocked(d)) unlock(d)
  else openLock(d)
}

const lockTitle = computed(() => {
  const d = lockTarget.value?.device
  if (d) return t('classroom.lock_title_one', { hostname: d.hostname })
  if (lockTarget.value?.ticked.length) return t('classroom.lock_title_selected', { count: lockTarget.value.ticked.length })
  return many.value ? t('classroom.lock_title_rooms', { count: roomRows.value.length }) : t('classroom.lock_title_room', { room: single.value?.view.name ?? '' })
})

// ---------------------------------------------------------------- power, sign out, open a link
const powerMenu = ref<HTMLDetailsElement | null>(null)
const action = ref<{ kind: ActionKind; ids: string[] } | null>(null)
const rightFor = (kind: ActionKind) => (kind === 'open_url' ? 'can_open_url' : 'can_power')
/** Those of these PCs that are still in a shown room granting the right, in the room they are in now. */
function actionTargets(kind: ActionKind, ids: Iterable<string>): { roomId: string; device: ScreenDevice }[] {
  const wanted = new Set(ids)
  return devices.value.flatMap((device) => {
    const roomId = deviceRoom.value.get(device.id)
    return wanted.has(device.id) && roomId && views.value[roomId]?.[rightFor(kind)] ? [{ roomId, device }] : []
  })
}
// Settled when the dialog opens, less the PCs that left since: one of those would make the server refuse the room.
const openTargets = computed(() => (action.value ? actionTargets(action.value.kind, action.value.ids) : []))
const canLockAny = computed(() => roomRows.value.some((r) => r.view.can_lock))
const canPower = computed(() => roomRows.value.some((r) => r.view.can_power))
const canOpenUrl = computed(() => roomRows.value.some((r) => r.view.can_open_url))

/** The dialog gets the ticked PCs (else all shown) whose room grants the right; it leaves out those whose agent can't. */
function openAction(kind: ActionKind) {
  if (powerMenu.value) powerMenu.value.open = false
  const targets = actionTargets(kind, (chosen.value.length ? chosen.value : shown.value).map((d) => d.id))
  if (targets.length) action.value = { kind, ids: targets.map((x) => x.device.id) }
}

/** "Turn on": the ticked PCs (else all shown) that are off, per room. The server has a PC on the same network that is on send the packet. */
async function wake() {
  if (powerMenu.value) powerMenu.value.open = false
  const byRoom = new Map<string, string[]>()
  for (const d of chosen.value.length ? chosen.value : shown.value) {
    const roomId = deviceRoom.value.get(d.id)
    if (roomId && views.value[roomId]?.can_power && !isOnline(d)) byRoom.set(roomId, [...(byRoom.get(roomId) ?? []), d.id])
  }
  const total = { sent: 0, already_on: 0, no_relay: 0, unsupported: 0 }
  try {
    for (const [roomId, ids] of byRoom) {
      const out = await api.post<ActionOut>(`/classroom/rooms/${roomId}/actions`, { kind: 'wake', device_ids: ids })
      for (const k of Object.keys(total) as (keyof typeof total)[]) total[k] += out[k] ?? 0
    }
  } catch (e) {
    return say(errorText(e), false)
  }
  say(t('classroom.wake_result', total) + (total.sent ? ` ${t('classroom.wake_hint')}` : ''), total.sent > 0)
}

function actionDone(out: ActionOut) {
  // PCs whose agent can't do it were left out by the dialog: counted here, so the result can say so
  const able = { shutdown: 'can_power', reboot: 'can_power', logoff: 'can_logoff', open_url: 'can_open_url' } as const
  const flag = action.value && able[action.value.kind]
  const leftOut = flag ? openTargets.value.filter((x) => !x.device[flag]).length : 0
  say(t('classroom.actions.result', { ...out, unsupported: out.unsupported + leftOut }), out.sent > 0)
}

// ---------------------------------------------------------------- remote control
const controlling = ref<ScreenDevice | null>(null)

function controlledBy(d: ScreenDevice): string | null {
  return (live.value[d.id] ?? d).controlled_by ?? null
}

/** Offered for PCs that are on, not locked, without staff logged in, and whose agent can do it. */
function canControl(d: ScreenDevice): boolean {
  return !!viewOf(d)?.can_control && (live.value[d.id] ?? d).can_remote && isOnline(d) && !isLocked(d) && !isStaff(d)
}

/** A phone is too small to steer a PC: the button says so instead (a tablet or a computer will do). */
const onPhone = () => typeof window.matchMedia === 'function' && window.matchMedia('(pointer: coarse) and (max-width: 600px)').matches

function startControl(d: ScreenDevice) {
  enlarged.value = null
  if (onPhone()) say(t('classroom.control_phone'), false)
  else controlling.value = d
}

// ---------------------------------------------------------------- seating plan editor
const editing = ref(false)
const draft = reactive<ClassroomLayout>({ mode: 'auto', rows: 4, cols: 6, positions: {} })
const editError = ref('')
const dragging = ref<string | null>(null)
// after `editing`: the key reads it at once
watch([fitKey, zoom], refit, { flush: 'post' })

function startEditing() {
  const l = plan.value!
  // drop PCs that have left the shown rooms since the plan was saved
  const here = new Set(devices.value.map((d) => d.id))
  const positions = Object.fromEntries(Object.entries(l.positions).filter(([id]) => here.has(id)))
  Object.assign(draft, { mode: 'grid', rows: l.rows, cols: l.cols, positions })
  editError.value = ''
  editing.value = true
}

function place(id: string, r: number, c: number) {
  const occupant = cellDevice(r, c)
  if (occupant && occupant.id !== id) delete draft.positions[occupant.id]
  draft.positions[id] = [r, c]
}

function unplace(id: string) {
  delete draft.positions[id]
}

function onDrop(r: number | null, c: number | null) {
  if (!dragging.value) return
  if (r === null || c === null) unplace(dragging.value)
  else place(dragging.value, r, c)
  dragging.value = null
}

function autoFill() {
  // place every unplaced PC into the free cells, in hostname order
  for (const d of unplaced.value) {
    outer: for (let r = 0; r < draft.rows; r++)
      for (let c = 0; c < draft.cols; c++)
        if (!cellDevice(r, c)) {
          draft.positions[d.id] = [r, c]
          break outer
        }
  }
}

watch(
  () => [draft.rows, draft.cols],
  () => {
    for (const [id, [r, c]] of Object.entries(draft.positions))
      if (r >= draft.rows || c >= draft.cols) delete draft.positions[id]
  },
)

function storePlan(saved: ClassroomLayout) {
  if (many.value) {
    if (setLayout.value) setLayout.value.layout = saved
  } else if (single.value) single.value.view.layout = saved
}

async function saveLayout() {
  try {
    storePlan(await api.put<ClassroomLayout>(layoutUrl.value, draft))
    editing.value = false
  } catch (e) {
    editError.value = errorText(e)
  }
}

async function setMode(mode: 'auto' | 'grid') {
  if (!plan.value) return
  // nothing placed yet: saving the mode would store an empty plan, so open the editor instead
  if (mode === 'grid' && plan.value.mode !== 'grid' && !Object.keys(plan.value.positions).length) return startEditing()
  actionError.value = ''
  try {
    storePlan(await api.put<ClassroomLayout>(layoutUrl.value, { ...plan.value, mode }))
  } catch (e) {
    actionError.value = errorText(e)
  }
}

/** Forget the saved plan: a room goes back to the admin's prebuilt plan (or the default one), several rooms to the default. */
async function resetLayout() {
  if (!confirm(many.value || !single.value?.view.room_layout ? t('classroom.layout_reset_confirm') : t('classroom.layout_reset_confirm_room'))) return
  try {
    await api.del(layoutUrl.value)
    editing.value = false
    if (many.value) setLayout.value = await api.get<SetLayoutView>(layoutUrl.value)
    else if (single.value) {
      const fresh = await api.get<ClassroomRoomView>(`/classroom/rooms/${single.value.id}`)
      Object.assign(single.value.view, { layout: fresh.layout, room_layout: fresh.room_layout })
    }
  } catch (e) {
    editError.value = errorText(e)
  }
}
const resetText = computed(() => (!many.value && single.value?.view.room_layout ? t('classroom.layout_reset_room') : t('classroom.layout_reset')))
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./classroom') }}</h1>
    <p>{{ t('classroom.subtitle') }}</p>
  </div>
  <div v-if="rooms.length" class="room-bar">
    <!-- wide screens: one button per room; "Several rooms" (or Ctrl/Cmd+click) adds and removes rooms -->
    <div class="room-chips" role="group" :aria-label="t('classroom.rooms')">
      <span v-for="r in rooms" :key="r.id" class="chip-wrap">
        <button v-if="canStar" type="button" class="ghost small star" :aria-pressed="favourites.includes(r.id)"
                :title="t('classroom.favourite')" :aria-label="`${t('classroom.favourite')}: ${label(r.id)}`"
                @click="toggleFavourite(r.id)">{{ favourites.includes(r.id) ? '★' : '☆' }}</button>
        <button type="button" class="ghost small chip" :class="{ active: selected.includes(r.id) }"
                :aria-pressed="selected.includes(r.id)" @click="onChip(r.id, $event)">
          <span v-if="several" aria-hidden="true">{{ selected.includes(r.id) ? '☑' : '☐' }}</span>
          {{ optionText(r) }}
        </button>
      </span>
      <button v-if="rooms.length > 1" type="button" class="ghost small" :class="{ active: several }" :aria-pressed="several"
              :title="t('classroom.several_hint')" @click="several = !several">{{ t('classroom.several') }}</button>
    </div>
    <!-- phones: a dropdown with a tick box per room -->
    <details class="menu room-list">
      <summary class="button ghost">{{ summaryText }}</summary>
      <div class="menu-items card room-checks">
        <div v-for="r in rooms" :key="r.id" class="room-check">
          <label class="check">
            <input type="checkbox" :checked="selected.includes(r.id)" :disabled="selected.length === 1 && selected.includes(r.id)"
                   @change="pickRoom(r.id, true)" />
            {{ optionText(r) }}
          </label>
          <button v-if="canStar" type="button" class="ghost small star" :aria-pressed="favourites.includes(r.id)"
                  :title="t('classroom.favourite')" :aria-label="`${t('classroom.favourite')}: ${label(r.id)}`"
                  @click="toggleFavourite(r.id)">{{ favourites.includes(r.id) ? '★' : '☆' }}</button>
        </div>
      </div>
    </details>
  </div>

  <div v-if="actionError" class="alert err">{{ actionError }}</div>
  <div v-if="error && error !== actionError" class="alert err">{{ error }}</div>
  <p v-if="!rooms.length && !error" class="empty">{{ t('classroom.no_rooms') }}</p>

  <template v-if="ready">
    <div class="toolbar">
      <span v-if="status && !status.enabled" class="badge warning">{{ t('classroom.disabled') }}</span>
      <span v-else-if="status" class="badge ok" :title="t('classroom.privacy_note')">
        ● {{ t('classroom.live', { seconds: status.interval_s }) }}
      </span>
      <span v-if="lockedCount" class="badge warning">{{ t('classroom.locked_count', { count: lockedCount }) }}</span>
      <span v-if="notAppliedCount" class="badge danger" :title="t('classroom.lock_not_applied')">
        {{ t('classroom.lock_not_applied_count', { count: notAppliedCount }) }}
      </span>
      <span class="grow"></span>
      <template v-if="!editing">
        <button v-if="actionableShown.length" class="ghost small" :aria-pressed="allPicked" @click="toggleAll">
          {{ allPicked ? t('classroom.select_none') : t('classroom.select_all') }}
        </button>
        <template v-if="canLockAny && devices.length">
          <button class="ghost small" @click="openLock(null)">
            {{ chosen.length ? t('classroom.lock_selected', { count: chosen.length }) : t('classroom.lock_all') }}
          </button>
          <button v-if="anyLocked" class="ghost small" @click="unlock(null)">
            {{ chosen.length ? t('classroom.unlock_selected', { count: chosen.length }) : t('classroom.unlock_all') }}
          </button>
        </template>
        <details v-if="canPower && devices.length" ref="powerMenu" class="menu small">
          <summary>{{ t('classroom.actions.menu') }}</summary>
          <div class="menu-items card power-items">
            <button class="ghost small" @click="openAction('shutdown')">{{ t('classroom.actions.menu_shutdown') }}</button>
            <button class="ghost small" @click="openAction('reboot')">{{ t('classroom.actions.menu_reboot') }}</button>
            <button class="ghost small" @click="openAction('logoff')">{{ t('classroom.actions.menu_logoff') }}</button>
            <button class="ghost small" :title="t('classroom.wake_hint')" @click="wake">{{ t('classroom.wake') }}</button>
          </div>
        </details>
        <button v-if="canOpenUrl && devices.length" class="ghost small" @click="openAction('open_url')">
          {{ t('classroom.actions.open_link') }}
        </button>
      </template>
      <div class="zoom">
        <input type="range" :min="TILE_MIN" :max="TILE_MAX" step="10" :value="tileWidth" :aria-label="t('classroom.zoom')"
               @input="zoom = Number(($event.target as HTMLInputElement).value)" />
        <button class="ghost small" :class="{ active: zoom === 'fit' }" :aria-pressed="zoom === 'fit'"
                @click="zoom = zoom === 'fit' ? tileWidth : 'fit'">{{ t('classroom.zoom_fit') }}</button>
      </div>
      <template v-if="!editing">
        <div v-if="plan?.mode === 'auto'" class="segmented">
          <button class="ghost small" :class="{ active: onlineOnly }" :aria-pressed="onlineOnly" @click="onlineOnly = !onlineOnly">
            {{ t('classroom.online_only') }}
          </button>
        </div>
        <div class="segmented">
          <button class="ghost small" :class="{ active: plan?.mode === 'auto' }" :disabled="!canEditLayout"
                  @click="setMode('auto')">{{ t('classroom.mode_auto') }}</button>
          <button class="ghost small" :class="{ active: plan?.mode === 'grid' }" :disabled="!canEditLayout"
                  @click="setMode('grid')">{{ t('classroom.mode_grid') }}</button>
        </div>
        <button v-if="canEditLayout" class="ghost small" @click="startEditing">{{ t('classroom.edit_layout') }}</button>
        <button v-if="single && hasModule('dns') && can('dns.room_allow', single.id)" class="ghost small" @click="allowedOpen = true">
          {{ t('classroom.allowed_sites') }}
        </button>
      </template>
      <template v-else>
        <div class="field compact">
          <label>{{ t('classroom.rows') }}</label>
          <input v-model.number="draft.rows" type="number" min="1" max="20" />
        </div>
        <div class="field compact">
          <label>{{ t('classroom.cols') }}</label>
          <input v-model.number="draft.cols" type="number" min="1" max="20" />
        </div>
        <button class="ghost small" @click="autoFill">{{ t('classroom.auto_fill') }}</button>
        <button class="ghost small" @click="resetLayout">{{ resetText }}</button>
        <button class="ghost small" @click="editing = false">{{ t('common.cancel') }}</button>
        <button class="small" @click="saveLayout">{{ t('common.save') }}</button>
      </template>
    </div>
    <div v-if="editError" class="alert err">{{ editError }}</div>
    <div v-if="skipped" class="alert warn spread" role="status">
      <span>{{ t('classroom.lock_skipped', { count: skipped }) }}</span>
      <button class="ghost small" :aria-label="t('common.close')" @click="skipped = 0">✕</button>
    </div>
    <div v-if="unsupported" class="alert warn spread" role="status">
      <span>{{ t('classroom.lock_unsupported', { count: unsupported }) }}</span>
      <button class="ghost small" :aria-label="t('common.close')" @click="unsupported = 0">✕</button>
    </div>
    <p v-if="editing" class="muted small">{{ t('classroom.edit_hint') }}</p>
    <p v-if="!devices.length" class="empty">{{ t('classroom.no_devices') }}</p>

    <!-- seating plan: rows x cols as the PCs stand in the room -->
    <p v-if="layout?.mode === 'grid' && !editing && !hasPlaced && devices.length" class="empty">
      {{ t('classroom.no_plan') }}
      <button v-if="canEditLayout" class="ghost small" @click="startEditing">{{ t('classroom.edit_layout') }}</button>
    </p>
    <div v-if="layout && layout.mode === 'grid' && devices.length && (editing || hasPlaced)" ref="seatGrid" class="seat-grid"
         :style="{ gridTemplateColumns: seatColumns }">
      <template v-for="r in layout.rows" :key="r">
        <div v-for="c in layout.cols" :key="`${r}-${c}`" class="seat"
             :class="{ droppable: editing }"
             @dragover.prevent @drop="onDrop(r - 1, c - 1)">
          <template v-if="cellDevice(r - 1, c - 1)">
            <figure class="screen" :class="{ offline: !isOnline(cellDevice(r - 1, c - 1)!), picked: picked.has(cellDevice(r - 1, c - 1)!.id) }"
                    :draggable="editing" @dragstart="dragging = cellDevice(r - 1, c - 1)!.id"
                    :tabindex="editing ? undefined : 0" :role="editing ? undefined : 'button'"
                    @click="enlarge(cellDevice(r - 1, c - 1)!)"
                    @keydown.enter.self.prevent="enlarge(cellDevice(r - 1, c - 1)!)" @keydown.space.self.prevent="enlarge(cellDevice(r - 1, c - 1)!)">
              <div class="shot" :style="{ aspectRatio: aspect(live[cellDevice(r - 1, c - 1)!.id]?.thumb) }">
                <span v-if="isStaff(cellDevice(r - 1, c - 1)!)" class="placeholder staff"
                      :title="t('classroom.staff_session_hint')">🧑‍🏫 {{ t('classroom.staff_session') }}</span>
                <img v-else-if="thumbOf(cellDevice(r - 1, c - 1)!)" draggable="false"
                     :src="thumbOf(cellDevice(r - 1, c - 1)!)"
                     :class="{ stale: isStale(live[cellDevice(r - 1, c - 1)!.id]!.thumb!) }" alt="" />
                <span v-else class="placeholder">{{ isOnline(cellDevice(r - 1, c - 1)!) ? '…' : t('classroom.offline') }}</span>
                <template v-if="!isStaff(cellDevice(r - 1, c - 1)!)">
                <span v-if="isLocked(cellDevice(r - 1, c - 1)!)" class="lock-badge"
                      :title="lockNotApplied(cellDevice(r - 1, c - 1)!) ? t('classroom.lock_not_applied') : t('classroom.locked')">{{ lockNotApplied(cellDevice(r - 1, c - 1)!) ? '⚠️🔒' : '🔒' }}</span>
                <span v-else-if="controlledBy(cellDevice(r - 1, c - 1)!)" class="lock-badge"
                      :title="t('classroom.controlled_by', { name: controlledBy(cellDevice(r - 1, c - 1)!)! })">🖱</span>
                <span v-if="onForeignDesktop(cellDevice(r - 1, c - 1)!)" class="desktop-badge"
                      :title="t('classroom.foreign_desktop_hint')">⚠️ {{ t('classroom.foreign_desktop') }}</span>
                </template>
              </div>
              <figcaption>
                <strong class="mono" :title="cellDevice(r - 1, c - 1)!.hostname">{{ cellDevice(r - 1, c - 1)!.hostname }}</strong>
                <span class="muted" :title="userOf(cellDevice(r - 1, c - 1)!) ?? ''">👤 {{ userOf(cellDevice(r - 1, c - 1)!) ?? '–' }}</span>
                <span v-if="many" class="muted">{{ roomText(cellDevice(r - 1, c - 1)!) }}</span>
                <div class="tile-actions">
                  <label v-if="!editing && actionable(cellDevice(r - 1, c - 1)!)" class="pick" @click.stop>
                    <input type="checkbox" :checked="picked.has(cellDevice(r - 1, c - 1)!.id)"
                           :aria-label="t('classroom.select_one', { hostname: cellDevice(r - 1, c - 1)!.hostname })" @change="togglePick(cellDevice(r - 1, c - 1)!.id)" />
                  </label>
                  <button v-if="editing" class="ghost small" :aria-label="t('classroom.unplace')"
                          @click.stop="unplace(cellDevice(r - 1, c - 1)!.id)">✕</button>
                  <button v-else-if="viewOf(cellDevice(r - 1, c - 1)!)?.can_lock" class="ghost small lock-toggle"
                          :title="isLocked(cellDevice(r - 1, c - 1)!) ? t('classroom.unlock') : t('classroom.lock')"
                          :aria-label="isLocked(cellDevice(r - 1, c - 1)!) ? t('classroom.unlock') : t('classroom.lock')"
                          @click.stop="toggleLock(cellDevice(r - 1, c - 1)!)">{{ isLocked(cellDevice(r - 1, c - 1)!) ? '🔓' : '🔒' }}</button>
                  <button v-if="!editing && canControl(cellDevice(r - 1, c - 1)!)" class="ghost small lock-toggle"
                          :title="t('classroom.control')" :aria-label="t('classroom.control')"
                          @click.stop="startControl(cellDevice(r - 1, c - 1)!)">🖱</button>
                </div>
              </figcaption>
            </figure>
          </template>
          <select v-else-if="editing && unplaced.length" class="seat-select" @change="place(($event.target as HTMLSelectElement).value, r - 1, c - 1)">
            <option value="">+</option>
            <option v-for="d in unplaced" :key="d.id" :value="d.id">{{ d.hostname }}</option>
          </select>
        </div>
      </template>
    </div>

    <!-- auto order (and PCs not placed on the seating plan) -->
    <p v-if="onlineOnly && !editing && layout?.mode === 'auto' && devices.length && !devices.some(isOnline)" class="empty">
      {{ t('classroom.none_online') }}
    </p>
    <template v-if="layout && devices.length && (layout.mode === 'auto' || unplaced.length)">
      <h3 v-if="layout.mode === 'grid'" class="muted small">{{ t('classroom.unplaced') }}</h3>
      <div ref="screenGrid" class="screen-grid" :style="{ gridTemplateColumns: tileColumns }" @dragover.prevent @drop="onDrop(null, null)">
        <template v-for="g in listed" :key="g.id">
        <h3 v-if="many && g.devices.length" class="room-head">{{ g.label }}</h3>
        <figure v-for="d in g.devices" :key="d.id" class="screen"
                :class="{ offline: !isOnline(d), picked: picked.has(d.id) }" :draggable="editing" @dragstart="dragging = d.id"
                :tabindex="editing ? undefined : 0" :role="editing ? undefined : 'button'" @click="enlarge(d)"
                @keydown.enter.self.prevent="enlarge(d)" @keydown.space.self.prevent="enlarge(d)">
          <div class="shot" :style="{ aspectRatio: aspect(live[d.id]?.thumb) }">
            <span v-if="isStaff(d)" class="placeholder staff" :title="t('classroom.staff_session_hint')">🧑‍🏫 {{ t('classroom.staff_session') }}</span>
            <img v-else-if="thumbOf(d)" draggable="false" :src="thumbOf(d)"
                 :class="{ stale: isStale(live[d.id]!.thumb!) }" alt="" />
            <span v-else class="placeholder">{{ isOnline(d) ? '…' : t('classroom.offline') }}</span>
            <template v-if="!isStaff(d)">
              <span v-if="isLocked(d)" class="lock-badge"
                    :title="lockNotApplied(d) ? t('classroom.lock_not_applied') : t('classroom.locked')">{{ lockNotApplied(d) ? '⚠️🔒' : '🔒' }}</span>
              <span v-else-if="controlledBy(d)" class="lock-badge" :title="t('classroom.controlled_by', { name: controlledBy(d)! })">🖱</span>
              <span v-if="onForeignDesktop(d)" class="desktop-badge" :title="t('classroom.foreign_desktop_hint')">⚠️ {{ t('classroom.foreign_desktop') }}</span>
            </template>
          </div>
          <figcaption>
            <strong class="mono" :title="d.hostname">{{ d.hostname }}</strong>
            <span class="muted" :title="userOf(d) ?? ''">👤 {{ userOf(d) ?? '–' }}</span>
            <div class="tile-actions">
              <label v-if="!editing && actionable(d)" class="pick" @click.stop>
                <input type="checkbox" :checked="picked.has(d.id)" :aria-label="t('classroom.select_one', { hostname: d.hostname })"
                       @change="togglePick(d.id)" />
              </label>
              <button v-if="viewOf(d)?.can_lock && !editing" class="ghost small lock-toggle"
                      :title="isLocked(d) ? t('classroom.unlock') : t('classroom.lock')"
                      :aria-label="isLocked(d) ? t('classroom.unlock') : t('classroom.lock')"
                      @click.stop="toggleLock(d)">{{ isLocked(d) ? '🔓' : '🔒' }}</button>
              <button v-if="!editing && canControl(d)" class="ghost small lock-toggle" :title="t('classroom.control')"
                      :aria-label="t('classroom.control')" @click.stop="startControl(d)">🖱</button>
            </div>
          </figcaption>
        </figure>
        </template>
      </div>
    </template>
  </template>

  <!-- enlarged screen: its own near-full-viewport overlay (Modal is capped at 820px wide) -->
  <Teleport to="body">
    <div v-if="enlarged" class="viewer-backdrop" @mousedown.self="closeEnlarged">
      <div class="viewer card" role="dialog" aria-modal="true">
        <div class="spread viewer-head">
          <h2>{{ enlarged.hostname }}</h2>
          <div class="actions">
            <button ref="viewerClose" class="ghost small" :aria-label="t('common.close')" @click="closeEnlarged">✕</button>
          </div>
        </div>
        <div class="viewer-body">
          <span v-if="isStaff(enlarged)" class="placeholder staff">🧑‍🏫 {{ t('classroom.staff_session') }}</span>
          <img v-else-if="live[enlarged.id]?.detail" :src="frameUrl(enlarged.id, 'detail', live[enlarged.id]!.detail!)" alt="" />
          <img v-else-if="thumbOf(enlarged)" :src="thumbOf(enlarged)" alt="" />
          <span v-else class="placeholder">…</span>
        </div>
        <div class="spread" style="margin: 8px 0 0">
          <p class="muted small" style="margin: 0">
            👤 {{ userOf(enlarged) ?? t('classroom.nobody') }}
            <template v-if="live[enlarged.id]?.detail"> · {{ fmtRelative(new Date(serverNow() - live[enlarged.id]!.detail!.age_s * 1000).toISOString()) }}</template>
            <template v-if="isStaff(enlarged)"> · 🧑‍🏫 {{ t('classroom.staff_session') }}</template>
            <template v-else-if="lockNotApplied(enlarged)"> · ⚠️🔒 {{ t('classroom.lock_not_applied') }}</template>
            <template v-else-if="isLocked(enlarged)"> · 🔒 {{ t('classroom.locked') }}</template>
            <template v-if="!isStaff(enlarged) && onForeignDesktop(enlarged)"> · ⚠️ {{ t('classroom.foreign_desktop_hint') }}</template>
          </p>
          <div class="actions">
            <button v-if="canControl(enlarged)" class="ghost small" @click="startControl(enlarged)">
              🖱 {{ t('classroom.control') }}
            </button>
            <button v-if="viewOf(enlarged)?.can_lock" class="small" :class="{ ghost: isLocked(enlarged) }" @click="toggleLock(enlarged)">
              {{ isLocked(enlarged) ? t('classroom.unlock') : t('classroom.lock') }}
            </button>
          </div>
        </div>
      </div>
    </div>
  </Teleport>

  <div v-if="notice" class="toast alert spread" :class="notice.ok ? 'ok' : 'warn'" role="status">
    <span>{{ notice.text }} <span class="muted small">{{ notice.at }}</span></span>
    <button class="ghost small" :aria-label="t('common.close')" @click="notice = null">✕</button>
  </div>
  <RemoteControl v-if="controlling" :device="controlling" @close="controlling = null" />
  <RoomAllowedSites v-if="allowedOpen && single" :room-id="single.id" :room-name="single.label" @close="allowedOpen = false" />
  <PcActionsDialog v-if="action" :kind="action.kind" :targets="openTargets" @close="action = null" @done="actionDone" />

  <Modal v-if="lockTarget" :title="lockTitle" @close="lockTarget = null">
    <form class="stack" @submit.prevent="lock">
      <div v-if="lockError" class="alert err">{{ lockError }}</div>
      <div class="field">
        <label>{{ t('classroom.lock_message') }}</label>
        <!-- lock_default: what the PCs show without a text, in the school's block page
             language (not this browser's): the server decides it -->
        <textarea v-model="lockMessage" maxlength="500" rows="3" autofocus
                  :placeholder="lockView?.lock_default"></textarea>
        <span v-if="!lockMessage.trim()" class="muted small">
          {{ t('classroom.lock_default_hint', { text: lockView?.lock_default ?? '' }) }}
        </span>
      </div>
      <p class="muted small" style="margin: 0">{{ t('classroom.lock_hint') }}</p>
      <div class="actions">
        <button type="button" class="ghost" @click="lockTarget = null">{{ t('common.cancel') }}</button>
        <button :disabled="lockBusy">🔒 {{ t('classroom.lock') }}</button>
      </div>
    </form>
  </Modal>
</template>

<style scoped>
.screen-grid {
  display: grid;
  justify-content: start;
  align-items: start; /* each card as tall as its own screen */
  gap: 12px;
  margin-bottom: 16px;
}
.seat-grid {
  display: grid;
  justify-content: start;
  align-items: start;
  gap: 10px;
  margin-bottom: 16px;
  padding-top: 1px; /* room for the hover lift */
  overflow-x: auto; /* a plan wider than the screen scrolls instead of squeezing the seats */
  overflow-y: hidden;
}
.seat-grid .screen:focus-visible {
  outline-offset: -2px; /* the scroll box would cut an outline outside the tile */
}
.zoom {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.zoom input {
  width: 130px;
  padding: 0;
  border: 0;
  background: none;
  accent-color: var(--accent);
}
.toolbar > .field.compact {
  flex: 0 0 auto;
}
.toolbar > .field.compact input {
  width: 70px;
}
.seat {
  min-height: 90px;
  border-radius: var(--radius);
}
.seat.droppable {
  border: 1px dashed var(--border);
  display: grid;
  place-items: center;
}
.seat.droppable > .screen {
  width: 100%;
}
.seat-select {
  width: 100%;
  max-width: 70px;
  min-width: 0;
}
.screen {
  margin: 0;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  cursor: pointer;
  transition: border-color 0.15s, transform 0.15s;
}
.screen:hover {
  border-color: var(--accent);
  transform: translateY(-1px);
}
.screen:focus-visible {
  border-color: var(--accent);
  outline: 2px solid var(--accent);
}
.screen.picked {
  border-color: var(--accent);
  outline: 2px solid var(--accent);
  outline-offset: -2px;
}
.screen.offline {
  opacity: 0.5;
}
.shot {
  position: relative; /* for the lock badge */
  background: #000;
  display: grid;
  place-items: center;
  width: 100%;
  overflow: hidden;
}
.desktop-badge {
  position: absolute;
  top: 6px;
  left: 6px;
  padding: 2px 6px;
  border-radius: var(--radius);
  background: rgba(0, 0, 0, 0.65);
  color: #fff;
  font-size: 12px;
  line-height: 1.3;
}
.lock-badge {
  position: absolute;
  top: 6px;
  right: 6px;
  padding: 2px 6px;
  border-radius: var(--radius);
  background: rgba(0, 0, 0, 0.65);
  font-size: 14px;
  line-height: 1.3;
}
.lock-toggle {
  padding: 0 6px;
}
.shot img {
  width: 100%;
  height: 100%;
  object-fit: contain; /* any aspect ratio, never cropped or stretched */
  display: block;
}
.shot img.stale {
  filter: grayscale(1) brightness(0.6);
}
.viewer-backdrop {
  position: fixed;
  inset: 0;
  z-index: 20; /* the lock dialog comes later in the page: it stays on top */
  background: #0000008c;
  display: grid;
  grid-template: minmax(0, 1fr) / minmax(0, 1fr); /* height: 100% of the dialog = this box, not its content */
  place-items: center;
  padding: 8px;
}
.viewer {
  width: 100%;
  height: 100%;
  margin: 0;
  display: flex;
  flex-direction: column;
  padding: 12px;
}
.viewer-head {
  margin-bottom: 8px;
}
.viewer-head h2 {
  margin: 0;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.viewer-body {
  flex: 1;
  min-height: 0;
  background: #000;
  border-radius: var(--radius);
  display: grid;
  grid-template: minmax(0, 1fr) / minmax(0, 1fr); /* the img box is exactly this box (an auto row lets it overflow) */
  place-items: center;
  overflow: hidden;
  touch-action: pinch-zoom pan-x pan-y;
}
.viewer-body img {
  width: 100%;
  height: 100%;
  object-fit: contain; /* fitted: any aspect ratio, never cropped or stretched */
}
.placeholder {
  color: var(--muted);
  font-size: 13px;
}
.placeholder.staff {
  color: var(--warn);
  padding: 8px;
  text-align: center;
}
.alert.warn {
  border: 1px solid var(--warn);
  background: color-mix(in srgb, var(--warn) 14%, transparent);
}
figcaption {
  display: flex;
  flex-direction: column; /* host name, user, buttons: one per row */
  align-items: stretch;
  gap: 2px;
  padding: 6px 10px;
  font-size: 13px;
}
figcaption strong,
figcaption .muted {
  min-width: 0;
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.tile-actions {
  display: none; /* no buttons for this tile: no empty row */
  flex-wrap: wrap; /* a narrow tile on a touch screen: the 44 px buttons go on a second row */
  gap: 6px;
  margin-top: 2px;
}
.tile-actions:has(> button, > label) {
  display: flex;
  align-items: center;
}
.pick {
  display: inline-flex;
  align-items: center;
  padding: 0 6px;
  cursor: pointer;
}
.pick input {
  margin: 0;
  width: 16px;
  height: 16px;
  accent-color: var(--accent);
}
.room-bar {
  margin-bottom: 14px;
}
.room-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.chip-wrap {
  display: inline-flex;
  gap: 2px;
}
.room-check {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.star[aria-pressed='true'] {
  color: var(--accent);
}
.room-chips button[aria-pressed='true'] {
  background: var(--accent-soft);
  border-color: var(--accent);
}
.room-list {
  display: none; /* phones only */
}
.room-checks {
  padding: 10px 12px; /* the phone rule in app.css puts it between the 14 px gutters */
  gap: 8px;
}
.toast {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  position: fixed;
  left: 16px;
  right: 16px;
  bottom: 16px;
  max-width: 520px;
  margin: 0 auto;
  z-index: 30; /* over the enlarged screen (20) */
  box-shadow: 0 10px 30px #00000080;
}
.toast > span {
  flex: 1;
  min-width: 0;
}
.power-items {
  min-width: 160px;
}
.room-head {
  grid-column: 1 / -1; /* a heading across the grid, the room's tiles under it */
  margin: 4px 0 0;
  font-size: 15px;
}
.room-head:first-child {
  margin-top: 0;
}
@media (pointer: coarse) {
  .pick {
    min-width: 44px;
    min-height: 44px;
    justify-content: center;
  }
  .pick input {
    width: 22px;
    height: 22px;
  }
  .lock-toggle {
    min-width: 44px;
    min-height: 44px;
  }
  .zoom input {
    height: 44px;
  }
}
@media (max-width: 600px) {
  .room-chips {
    display: none;
  }
  .room-list {
    display: block;
  }
  .zoom {
    flex: 1 1 100%;
  }
  .zoom input {
    flex: 1;
  }
}
.segmented {
  display: inline-flex;
  gap: 0;
}
.segmented button.active,
.zoom button.active {
  background: var(--accent-soft);
}
@media (prefers-reduced-motion: reduce) {
  .screen {
    transition: none;
  }
}
</style>
