<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Monitoring: the screens of a room's computers.
//
// While this page is open and visible it "watches" the room: it sends a keep-alive
// every few seconds, and only then do the room's PCs send screens (thumbnails; full
// size only for the one enlarged). Hidden tab / leaving the page stops watching at
// once, so PCs stop sending and the server drops the frames (it keeps none).
//
// Screen lock: teachers lock the whole room or single PCs with a message; the PCs show
// it with the school's logo and block keyboard and mouse until unlocked. Unlike
// watching, a lock stays when this page closes (it's stored on the server).
//
// Remote control (🖱): one PC's screen live, with mouse and keyboard, in its own view
// (components/RemoteControl.vue); it ends when that view closes.
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { ApiError, api, errorText } from '../api/client'
import type {
  ClassroomLayout,
  ClassroomRoom,
  ClassroomRoomView,
  FrameInfo,
  LockOut,
  ScreenDevice,
  WatchDevice,
  WatchOut,
} from '../api/types'
import Modal from '../components/Modal.vue'
import RemoteControl from '../components/RemoteControl.vue'
import RoomAllowedSites from '../components/RoomAllowedSites.vue'
import { fmtRelative, roomLabels } from '../format'
import { createFrameLoader } from '../frameLoader'
import { t } from '../i18n'
import { can, hasModule } from '../session'
import { serverNow } from '../serverClock'
import { TILE_MAX, TILE_MIN, fitTileWidth } from '../tileFit'

const rooms = ref<ClassroomRoom[]>([])
// A teacher may have rooms of the same name in two buildings: such rooms are told apart by their building.
const roomLabel = computed(() => roomLabels(rooms.value))
const roomId = ref<string>(localStorageGet('smp.classroom.room') ?? '')
const view = ref<ClassroomRoomView | null>(null)
const live = ref<Record<string, WatchDevice>>({})
const status = ref<WatchOut | null>(null)
const error = ref('')
const enlarged = ref<ScreenDevice | null>(null)
const allowedOpen = ref(false)
const session = crypto.randomUUID()
let timer: number | undefined
let watching = '' // room id we told the server we watch
let wanted = '' // room the current keep-alive loop is for ('' once stopped)
let generation = 0 // bumped by every tick/stop: only the newest keep-alive loop continues
// Set when the page is left. Loading the room is awaited before the first keep-alive,
// so a tick can still be started after that: it must not watch the room again.
let unmounted = false

function localStorageGet(key: string): string | null {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

// ---------------------------------------------------------------- loading
async function loadRooms() {
  try {
    rooms.value = await api.get<ClassroomRoom[]>('/classroom/rooms')
    if (!rooms.value.some((r) => r.id === roomId.value)) roomId.value = rooms.value[0]?.id ?? ''
  } catch (e) {
    error.value = errorText(e)
  }
}

async function loadRoom() {
  view.value = null
  live.value = {}
  clearThumbs()
  status.value = null
  if (!roomId.value) return
  try {
    view.value = await api.get<ClassroomRoomView>(`/classroom/rooms/${roomId.value}`)
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  }
}

// ---------------------------------------------------------------- watching (keep-alive)
async function tick() {
  window.clearTimeout(timer)
  const mine = ++generation
  const room = roomId.value
  if (unmounted || document.hidden || !room) return
  wanted = room
  try {
    const out = await api.post<WatchOut>(`/classroom/rooms/${room}/watch`, {
      session,
      detail_device_id: enlarged.value?.id ?? null,
    })
    if (mine !== generation) {
      // Stopped, or a newer tick started, while this request was in flight. The
      // server now has a session for `room`: if no loop watches that room any more
      // (page left, tab hidden, other room chosen), end it instead of leaving the
      // PCs uploading until it times out. A newer loop for the same room keeps it.
      if (wanted === room) watching = room
      else sendStop(room)
      return
    }
    watching = room
    status.value = out
    live.value = Object.fromEntries(out.devices.map((d) => [d.id, d]))
    queueThumbs(out.devices)
    error.value = ''
  } catch (e) {
    if (mine !== generation) return
    if (e instanceof ApiError && e.status === 404 && enlarged.value) {
      enlarged.value = null // the enlarged PC left the room: close it and carry on
      timer = window.setTimeout(tick, 0)
      return
    }
    error.value = errorText(e)
    if (e instanceof ApiError && e.code === 'module.disabled') {
      live.value = {} // Monitoring was switched off: no stale thumbnails, no "Live"
      status.value = null
      clearThumbs()
      return
    }
  }
  // Fast while a screen is enlarged; at most 5 s so the server keeps the session.
  const every = enlarged.value ? (status.value?.detail_interval_s ?? 2) : (status.value?.interval_s ?? 5)
  timer = window.setTimeout(tick, Math.min(Math.max(every, 1), 5) * 1000)
}

function stopWatching(keepalive = false) {
  window.clearTimeout(timer)
  generation++
  wanted = ''
  if (!watching) return
  const room = watching
  watching = ''
  sendStop(room, keepalive)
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

watch(roomId, async (id, old) => {
  if (old) stopWatching()
  try {
    if (id) localStorage.setItem('smp.classroom.room', id)
  } catch {
    /* not remembered */
  }
  enlarged.value = null
  editing.value = false
  skipped.value = 0
  await loadRoom()
  tick()
})

// Escape closes the viewer, unless the lock dialog opened over it is the one meant (its own Escape runs after this).
function onEscape(e: KeyboardEvent) {
  if (e.key === 'Escape' && enlarged.value && !lockTarget.value) closeEnlarged()
}

onMounted(async () => {
  window.addEventListener('keydown', onEscape)
  document.addEventListener('visibilitychange', onVisibility)
  window.addEventListener('pagehide', onPageHide)
  const stored = roomId.value
  await loadRooms() // may pick another room: then the roomId watcher loads it
  if (roomId.value === stored) {
    await loadRoom()
    tick()
  }
})
onBeforeUnmount(() => {
  unmounted = true
  window.removeEventListener('keydown', onEscape)
  document.removeEventListener('visibilitychange', onVisibility)
  window.removeEventListener('pagehide', onPageHide)
  stopWatching()
  clearThumbs()
})

// ---------------------------------------------------------------- screens
const naturalSort = (a: ScreenDevice, b: ScreenDevice) =>
  a.hostname.localeCompare(b.hostname, undefined, { numeric: true, sensitivity: 'base' })

// The keep-alive answer has the room's PCs as they are now (laptops that moved
// rooms, new names, who is logged in); the first load is only the starting point.
const devices = computed<ScreenDevice[]>(() => [...(status.value?.devices ?? view.value?.devices ?? [])].sort(naturalSort))
const layout = computed<ClassroomLayout | null>(() => (editing.value ? draft : view.value?.layout) ?? null)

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
// the tallest screen decides the tile height, so every tile fits
const fitRatio = computed(() => Math.min(16 / 9, ...shown.value.map((d) => aspectNumber(live.value[d.id]?.thumb))))
const fitKey = computed(() => {
  const l = layout.value
  return [l?.mode, l?.rows, l?.cols, shown.value.length, fitRatio.value, editing.value, !!unplaced.value.length].join()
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
  fitWidth.value = fitTileWidth(
    seats ? l.rows * l.cols : shown.value.length, el.clientWidth, window.innerHeight - top - free - 1,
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

// ---------------------------------------------------------------- screen lock
const lockTarget = ref<{ device: ScreenDevice | null } | null>(null) // device null: the whole room
const lockMessage = ref('')
const lockError = ref('')
const lockBusy = ref(false)

function isLocked(d: ScreenDevice): boolean {
  return (live.value[d.id] ?? d).locked
}

/** What the PC's agent says its screen really shows (agents that report it; fields of newer servers). */
type Shown = ScreenDevice & { lock_not_applied?: boolean; foreign_desktop?: boolean }
/** Locked in SMP, but the PC's lock screen isn't up (its agent says so). */
function lockNotApplied(d: ScreenDevice): boolean {
  return isLocked(d) && !!((live.value[d.id] ?? d) as Shown).lock_not_applied
}
/** The PC's screen is on a desktop of a program's own: the lock and the pictures don't reach it. */
function onForeignDesktop(d: ScreenDevice): boolean {
  return isOnline(d) && !!((live.value[d.id] ?? d) as Shown).foreign_desktop
}
const notAppliedCount = computed(() => devices.value.filter((d) => lockNotApplied(d) && !isStaff(d)).length)
// A stored lock on a staff PC has no effect while the staff member is there: not counted.
const lockedCount = computed(() => devices.value.filter((d) => isLocked(d) && !isStaff(d)).length)
const anyLocked = computed(() => devices.value.some(isLocked)) // for "Unlock all", staff PCs included
const skipped = ref(0) // PCs the last lock left alone because staff is logged in there
const unsupported = ref(0) // ...and because their agent can't lock the screen

function openLock(device: ScreenDevice | null) {
  skipped.value = unsupported.value = 0
  lockMessage.value = view.value?.lock_message ?? '' // the school's suggestion (settings)
  lockError.value = ''
  lockTarget.value = { device }
}

/** Show the server's answer at once, without waiting for the next keep-alive. */
function showLocked(out: LockOut) {
  const locked = new Set(out.locked)
  for (const d of [...(view.value?.devices ?? []), ...Object.values(live.value)]) d.locked = locked.has(d.id)
}

async function lock() {
  if (!lockTarget.value) return
  const device = lockTarget.value.device
  lockBusy.value = true
  try {
    const out = await api.post<LockOut>(`/classroom/rooms/${roomId.value}/lock`, {
      message: lockMessage.value,
      device_ids: device ? [device.id] : null,
    })
    showLocked(out)
    skipped.value = out.skipped
    unsupported.value = (out as LockOut & { unsupported?: number }).unsupported ?? 0
    lockTarget.value = null
  } catch (e) {
    lockError.value = errorText(e)
  } finally {
    lockBusy.value = false
  }
}

async function unlock(device: ScreenDevice | null) {
  skipped.value = unsupported.value = 0
  try {
    showLocked(await api.post<LockOut>(`/classroom/rooms/${roomId.value}/unlock`, {
      device_ids: device ? [device.id] : null,
    }))
  } catch (e) {
    error.value = errorText(e)
  }
}

function toggleLock(d: ScreenDevice) {
  if (isLocked(d)) unlock(d)
  else openLock(d)
}

// ---------------------------------------------------------------- remote control
const controlling = ref<ScreenDevice | null>(null)

function controlledBy(d: ScreenDevice): string | null {
  return (live.value[d.id] ?? d).controlled_by ?? null
}

/** Offered for PCs that are on, not locked, without staff logged in, and whose agent can do it. */
function canControl(d: ScreenDevice): boolean {
  return !!view.value?.can_control && (live.value[d.id] ?? d).can_remote && isOnline(d) && !isLocked(d) && !isStaff(d)
}

function startControl(d: ScreenDevice) {
  enlarged.value = null
  controlling.value = d
}

// ---------------------------------------------------------------- seating plan editor
const editing = ref(false)
const draft = reactive<ClassroomLayout>({ mode: 'auto', rows: 4, cols: 6, positions: {} })
const editError = ref('')
const dragging = ref<string | null>(null)
// after `editing`: the key reads it at once
watch([fitKey, zoom], refit, { flush: 'post' })

function startEditing() {
  const l = view.value!.layout
  // drop PCs that have left the room since the plan was saved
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

async function saveLayout() {
  try {
    const saved = await api.put<ClassroomLayout>(`/classroom/rooms/${roomId.value}/layout`, draft)
    view.value!.layout = saved
    editing.value = false
  } catch (e) {
    editError.value = errorText(e)
  }
}

async function setMode(mode: 'auto' | 'grid') {
  if (!view.value) return
  try {
    view.value.layout = await api.put<ClassroomLayout>(`/classroom/rooms/${roomId.value}/layout`, { ...view.value.layout, mode })
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <div class="page-head spread">
    <div>
      <h1>{{ t('nav./classroom') }}</h1>
      <p>{{ t('classroom.subtitle') }}</p>
    </div>
    <div v-if="rooms.length" class="field">
      <label for="classroom-room">{{ t('common.room') }}</label>
      <select id="classroom-room" v-model="roomId">
        <option v-for="r in rooms" :key="r.id" :value="r.id">
          {{ t('classroom.room_option', { name: roomLabel.get(r.id) ?? r.name, online: r.online, total: r.devices }) }}
        </option>
      </select>
    </div>
  </div>

  <div v-if="error" class="alert err">{{ error }}</div>
  <p v-if="!rooms.length && !error" class="empty">{{ t('classroom.no_rooms') }}</p>

  <template v-if="view">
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
      <template v-if="!editing && view.can_lock && devices.length">
        <button class="ghost small" @click="openLock(null)">{{ t('classroom.lock_all') }}</button>
        <button v-if="anyLocked" class="ghost small" @click="unlock(null)">{{ t('classroom.unlock_all') }}</button>
      </template>
      <div class="zoom">
        <input type="range" :min="TILE_MIN" :max="TILE_MAX" step="10" :value="tileWidth" :aria-label="t('classroom.zoom')"
               @input="zoom = Number(($event.target as HTMLInputElement).value)" />
        <button class="ghost small" :class="{ active: zoom === 'fit' }" :aria-pressed="zoom === 'fit'"
                @click="zoom = zoom === 'fit' ? tileWidth : 'fit'">{{ t('classroom.zoom_fit') }}</button>
      </div>
      <template v-if="!editing">
        <div v-if="view.layout.mode === 'auto'" class="segmented">
          <button class="ghost small" :class="{ active: onlineOnly }" :aria-pressed="onlineOnly" @click="onlineOnly = !onlineOnly">
            {{ t('classroom.online_only') }}
          </button>
        </div>
        <div class="segmented">
          <button class="ghost small" :class="{ active: view.layout.mode === 'auto' }" :disabled="!view.can_edit_layout"
                  @click="setMode('auto')">{{ t('classroom.mode_auto') }}</button>
          <button class="ghost small" :class="{ active: view.layout.mode === 'grid' }" :disabled="!view.can_edit_layout"
                  @click="setMode('grid')">{{ t('classroom.mode_grid') }}</button>
        </div>
        <button v-if="view.can_edit_layout" class="ghost small" @click="startEditing">{{ t('classroom.edit_layout') }}</button>
        <button v-if="hasModule('dns') && can('dns.room_allow', roomId)" class="ghost small" @click="allowedOpen = true">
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
    <div v-if="layout && layout.mode === 'grid' && devices.length" ref="seatGrid" class="seat-grid"
         :style="{ gridTemplateColumns: seatColumns }">
      <template v-for="r in layout.rows" :key="r">
        <div v-for="c in layout.cols" :key="`${r}-${c}`" class="seat"
             :class="{ droppable: editing }"
             @dragover.prevent @drop="onDrop(r - 1, c - 1)">
          <template v-if="cellDevice(r - 1, c - 1)">
            <figure class="screen" :class="{ offline: !isOnline(cellDevice(r - 1, c - 1)!) }"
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
                <div class="tile-actions">
                  <button v-if="editing" class="ghost small" :aria-label="t('classroom.unplace')"
                          @click.stop="unplace(cellDevice(r - 1, c - 1)!.id)">✕</button>
                  <button v-else-if="view.can_lock" class="ghost small lock-toggle"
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
        <figure v-for="d in visible(layout.mode === 'auto' ? devices : unplaced)" :key="d.id" class="screen"
                :class="{ offline: !isOnline(d) }" :draggable="editing" @dragstart="dragging = d.id"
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
              <button v-if="view.can_lock && !editing" class="ghost small lock-toggle"
                      :title="isLocked(d) ? t('classroom.unlock') : t('classroom.lock')"
                      :aria-label="isLocked(d) ? t('classroom.unlock') : t('classroom.lock')"
                      @click.stop="toggleLock(d)">{{ isLocked(d) ? '🔓' : '🔒' }}</button>
              <button v-if="!editing && canControl(d)" class="ghost small lock-toggle" :title="t('classroom.control')"
                      :aria-label="t('classroom.control')" @click.stop="startControl(d)">🖱</button>
            </div>
          </figcaption>
        </figure>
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
            <button v-if="view?.can_lock" class="small" :class="{ ghost: isLocked(enlarged) }" @click="toggleLock(enlarged)">
              {{ isLocked(enlarged) ? t('classroom.unlock') : t('classroom.lock') }}
            </button>
          </div>
        </div>
      </div>
    </div>
  </Teleport>

  <RemoteControl v-if="controlling" :device="controlling" @close="controlling = null" />
  <RoomAllowedSites v-if="allowedOpen && view" :room-id="roomId" :room-name="roomLabel.get(roomId) ?? view.name" @close="allowedOpen = false" />

  <Modal v-if="lockTarget" :title="lockTarget.device
           ? t('classroom.lock_title_one', { hostname: lockTarget.device.hostname })
           : t('classroom.lock_title_room', { room: view?.name ?? '' })" @close="lockTarget = null">
    <form class="stack" @submit.prevent="lock">
      <div v-if="lockError" class="alert err">{{ lockError }}</div>
      <div class="field">
        <label>{{ t('classroom.lock_message') }}</label>
        <!-- lock_default: what the PCs show without a text, in the school's block page
             language (not this browser's): the server decides it -->
        <textarea v-model="lockMessage" maxlength="500" rows="3" autofocus
                  :placeholder="view?.lock_default"></textarea>
        <span v-if="!lockMessage.trim()" class="muted small">
          {{ t('classroom.lock_default_hint', { text: view?.lock_default ?? '' }) }}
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
  gap: 6px;
  margin-top: 2px;
}
.tile-actions:has(> button) {
  display: flex;
}
@media (pointer: coarse) {
  .lock-toggle {
    min-width: 44px;
    min-height: 44px;
  }
  .zoom input {
    height: 44px;
  }
}
@media (max-width: 600px) {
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
