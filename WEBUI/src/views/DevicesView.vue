<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { agentUpdateBadge, agentUpdateLabel, agentUpdateTitle, type AgentUpdateBadge } from '../agentUpdate'
import { ApiError, api, errorText } from '../api/client'
import type { components } from '../api/schema'
import type { AgentDownload, ApproveIn, Building, Device, DeviceJoin, DeviceStatus, DeviceTunnel, InstallCommand, JoinRequest, Page, Room } from '../api/types'
import { copyText } from '../clipboard'
import AgentRollout from '../components/AgentRollout.vue'
import ColumnPicker, { savedColumns } from '../components/ColumnPicker.vue'
import Modal from '../components/Modal.vue'
import Pager from '../components/Pager.vue'
import RemotePicker from '../components/RemotePicker.vue'
import { deviceStatusClass, deviceStatusLabel, fmtDate, fmtFingerprint, fmtRelative, isOnline, roomLabels } from '../format'
import { t, tOr } from '../i18n'
import { ask, saved } from '../notify'
import { usePage, usePageSize } from '../paging'
import { serverNow } from '../serverClock'
import { can, canAnywhere, hasModule } from '../session'

const limit = usePageSize('devices')

const route = useRoute()
const router = useRouter()

// shallowRef avoids deep reactivity overhead on large API responses
const devices = shallowRef<Device[]>([])
const total = ref(0)
const offset = ref(0)
const rooms = ref<Room[]>([])
const error = ref('')
// What a button's action answered: apart from `error`, which every (10 s) refresh of the list clears.
const actionError = ref('')
// '' = all, '__none' = no room, otherwise a room id. Kept in the URL so dashboard/room links work.
const roomFilter = ref(typeof route.query.room_id === 'string' ? route.query.room_id : '')
const q = ref(typeof route.query.q === 'string' ? route.query.q : '')
// '' = all, otherwise a device status, or 'online' (seen in the last 90 s).
// The list API has no status parameter, so this filters in the browser (see load()).
const statusFilter = ref('')
const STATUS_FILTERS = ['active', 'online', 'pending', 'retired']
const statusFilterLabel = (s: string) => (s === 'online' ? t('devices.filter_online') : deviceStatusLabel(s))
// Which columns the table shows (the name and the actions always show), remembered in this browser.
const cols = savedColumns('smp.cols.devices', ['name', 'room', 'status', 'last_seen'])
const columnChoices = computed(() => [
  { key: 'room', label: t('common.room') },
  { key: 'status', label: t('common.status') },
  { key: 'last_seen', label: t('devices.last_seen') },
  { key: 'net', label: 'MAC / IP' },
  { key: 'os', label: 'OS' },
  { key: 'agent', label: t('devices.agent') },
])
const colCount = computed(() => 2 + (canWrite.value ? 1 : 0) + columnChoices.value.filter((c) => cols.value.includes(c.key)).length)
// A manager writes the computers of their buildings (the permission exists per building).
const canWrite = computed(() => canAnywhere('core.devices.write'))
const canWriteDevice = (d: Device) => can('core.devices.write', d.room_id)
// School-wide writers may leave a computer without a room; everyone else must pick one of
// their rooms (the server enforces it too).
const orgWide = computed(() => can('core.devices.write'))
const writableRooms = computed(() => rooms.value.filter((r) => can('core.devices.write', r.id)))

// Selected PCs (only those the person may change), kept across pages, cleared on a filter change.
const selected = reactive(new Map<string, Device>())
const pageWritable = computed(() => devices.value.filter(canWriteDevice))
const allOnPageSelected = computed(() => pageWritable.value.length > 0 && pageWritable.value.every((d) => selected.has(d.id)))
function toggleRow(d: Device) {
  if (!selected.delete(d.id)) selected.set(d.id, d)
}
function toggleAll() {
  const all = allOnPageSelected.value
  for (const d of pageWritable.value) {
    if (all) selected.delete(d.id)
    else selected.set(d.id, d)
  }
}

const moving = ref(false)
const moveRoom = ref('')
const moveDone = ref(0)
const moveTotal = ref(0)
const moveBusy = ref(false)
const moveErrors = ref<string[]>([])
function openMove() {
  moveRoom.value = ''
  moveDone.value = 0
  moveErrors.value = []
  moving.value = true
}
// One PATCH per PC (the server checks the old and the new room each time).
// shortcut: sequential, parallelize if moving a whole building is too slow.
async function moveSelected() {
  actionError.value = ''
  moveBusy.value = true
  moveErrors.value = []
  moveDone.value = 0
  moveTotal.value = selected.size
  for (const d of [...selected.values()]) {
    try {
      await api.patch(`/devices/${d.id}`, { room_id: moveRoom.value || null, room_mode: 'fixed' })
      selected.delete(d.id)
    } catch (e) {
      moveErrors.value.push(`${d.hostname}: ${errorText(e)}`)
    }
    moveDone.value++
  }
  moveBusy.value = false
  if (!moveErrors.value.length) {
    moving.value = false
    saved()
  }
  load()
}

// Two buildings may each have a room of the same name: such rooms are told apart by their building.
const roomLabel = computed(() => roomLabels(rooms.value))
const roomName = (id: string | null | undefined) => (id ? (roomLabel.value.get(id) ?? '?') : '–')

// An answer older than the one shown is dropped: it is for the filters before.
let loads = 0
let shownLoad = 0
async function load() {
  const mine = ++loads
  try {
    const page = await api.get<Page<Device>>('/devices', {
      room_id: roomFilter.value && roomFilter.value !== '__none' ? roomFilter.value : undefined,
      unassigned: roomFilter.value === '__none' ? true : undefined,
      q: q.value,
      status: statusFilter.value && statusFilter.value !== 'online' ? statusFilter.value : undefined,
      online: statusFilter.value === 'online' ? true : undefined,
      limit: limit.value,
      offset: offset.value,
    })
    if (mine < shownLoad) return
    shownLoad = mine
    devices.value = page.items
    total.value = page.total
    error.value = ''
  } catch (e) {
    if (mine < shownLoad) return
    error.value = errorText(e)
  }
  loadTunnel()
  loadJoin()
  loadDns()
}

// The status lists below are asked for the rows on screen only (not for every computer of the school), a
// hundred ids per request: the server takes up to 200, and the URL stays short.
const STATUS_CHUNK = 100
async function statusOfShown<T extends { device_id: string }>(path: string): Promise<Map<string, T>> {
  const ids = devices.value.map((d) => d.id)
  const out = new Map<string, T>()
  for (let i = 0; i < ids.length; i += STATUS_CHUNK) {
    for (const s of await api.get<T[]>(path, { device_id: ids.slice(i, i + STATUS_CHUNK) })) out.set(s.device_id, s)
  }
  return out
}

// ---------------------------------------------------------------- device tunnel (optional extra)
// Extra info on the same refresh as the list: if the module is absent or the request fails,
// the page just shows no tunnel info.
const tunnels = shallowRef<Map<string, DeviceTunnel>>(new Map())
async function loadTunnel() {
  if (!hasModule('tunnel')) return
  try {
    tunnels.value = await statusOfShown<DeviceTunnel>('/tunnel/status')
  } catch {
    tunnels.value = new Map()
  }
}

/** How the PC connects (LAN / public), only while it is online and reports one. */
function routeOf(d: Device): { label: string; title: string } | null {
  if (!isOnline(d.last_seen_at)) return null
  if (d.route === 'lan') return { label: t('devices.route_lan'), title: t('devices.route_lan_title') }
  if (d.route === 'public') return { label: t('devices.route_public'), title: t('devices.route_public_title') }
  return null
}

// The server decides the state (api.py tunnel_state): a healthy tunnel handshakes about every 2 minutes
// (more rarely with a slow keep-alive), so it only warns after 10 minutes without one, and only while
// the PC is online.
type TunnelState = 'gateway_down' | 'unregistered' | 'registered' | 'connected' | 'no_handshake' | 'offline'
/** The tunnel as the Devices page shows it; null = the tunnel is not on for this PC. */
function tunnelOf(d: Device): { state: TunnelState; info: DeviceTunnel } | null {
  const info = tunnels.value.get(d.id)
  if (!info?.enabled) return null
  return { state: info.state as TunnelState, info }
}
const TUNNEL_BADGE: Record<TunnelState, string> = {
  gateway_down: 'warning',
  unregistered: 'warning',
  registered: 'info',
  connected: 'ok',
  no_handshake: 'warning',
  offline: 'info',
}
function tunnelText(d: Device): string {
  const tu = tunnelOf(d)
  if (!tu) return ''
  const since = fmtRelative(tu.info.last_handshake_at)
  switch (tu.state) {
    case 'gateway_down':
      return t('devices.tunnel_gateway_down')
    case 'unregistered':
      return t('devices.tunnel_unregistered')
    case 'registered':
      return t('devices.tunnel_registered')
    case 'connected':
      return t('devices.tunnel_connected', { since })
    case 'offline':
      return t('devices.tunnel_offline', { since })
    default:
      return tu.info.last_handshake_at ? t('devices.tunnel_stale', { since }) : t('devices.tunnel_never')
  }
}
/** Compact form for the table row (the full sentence is the tooltip). */
function tunnelShort(d: Device): string {
  switch (tunnelOf(d)?.state) {
    case 'gateway_down':
      return t('devices.tunnel_short_gateway_down')
    case 'connected':
      return t('devices.tunnel_short_connected')
    case 'no_handshake':
      return t('devices.tunnel_short_stale')
    case 'offline':
      return t('devices.tunnel_short_offline')
    case 'registered':
      return t('devices.tunnel_short_registered')
    default:
      return t('devices.tunnel_short_unregistered')
  }
}

// ---------------------------------------------------------------- domain join (optional extra)
// Same idea as the tunnel: one extra request per refresh, scoped by the server; without the
// module (or when the request fails) the page shows no join info.
const joins = shallowRef<Map<string, DeviceJoin>>(new Map())
async function loadJoin() {
  if (!hasModule('domainjoin')) return
  try {
    joins.value = await statusOfShown<DeviceJoin>('/domainjoin/status')
  } catch {
    joins.value = new Map()
  }
}

// ---------------------------------------------------------------- agent DNS (optional extra)
// Same idea again: the state the agent reported, and whether staff resolve unfiltered there.
type DeviceDns = components['schemas']['DeviceDns']
const dnss = shallowRef<Map<string, DeviceDns>>(new Map())
async function loadDns() {
  if (!hasModule('agentdns')) return
  try {
    dnss.value = await statusOfShown<DeviceDns>('/agentdns/status')
  } catch {
    dnss.value = new Map()
  }
}
const DNS_BADGE: Record<string, string> = { active: 'ok', off: 'closed', bind_failed: 'danger', adapter_failed: 'danger' }
const dnsOf = (d: Device) => dnss.value.get(d.id)
function dnsLabel(i: DeviceDns): string {
  if (!i.reported) return t(i.awaiting_report ? 'devices.dns_awaiting_report' : 'devices.dns_unreported')
  const { state, route } = i.reported
  return t('devices.dns_state', { state: tOr(`devices.dns.${state}`, state), route: route ? ` · ${route}` : '' })
}
const dnsBadge = (i: DeviceDns) => (i.reported ? (DNS_BADGE[i.reported.state] ?? 'warning') : 'closed')
/** Browser block list entries the agent dropped (newer agents; it keeps the rest of the list). */
const dnsBrowserProblem = (i: DeviceDns): string =>
  (i.reported as { browser_list_problem?: string | null } | null | undefined)?.browser_list_problem ?? ''

// What a retry may start over from (the server decides too: 409 domainjoin.not_retryable).
const JOIN_RETRYABLE = ['requested', 'ready', 'failed', 'invalid_name', 'name_taken', 'unsupported_edition', 'joined_other_domain']
const JOIN_BADGE: Record<string, string> = {
  none: 'closed',
  requested: 'info',
  provisioning: 'info',
  ready: 'info',
  joined_pending_reboot: 'warning',
  joined: 'ok',
  leaving: 'warning',
  left_pending_reboot: 'warning',
  left: 'closed',
  leave_failed: 'danger',
  unsupported_edition: 'warning',
  invalid_name: 'warning',
  name_taken: 'warning',
  joined_other_domain: 'warning',
  trust_broken: 'danger',
  failed: 'danger',
  needs_agent_dns: 'warning',
  external_dc: 'closed',
}
// States whose server-side detail (English text) is worth a line of its own.
const JOIN_SHOWS_ERROR = ['requested', 'failed', 'leave_failed', 'invalid_name', 'name_taken']  // invalid_name: the badge says only "Rename the PC"
/** The join as the Devices page shows it; null = joining is not on for this PC (or it is not approved). A retired PC
 *  shows the last state it was left in (still in the domain, or out of it). */
const LEAVE_STATES = new Set(['leaving', 'left_pending_reboot', 'left', 'leave_failed'])
const IN_DOMAIN_STATES = new Set(['joined', 'joined_pending_reboot', 'trust_broken', 'leaving', 'left_pending_reboot', 'leave_failed'])
function joinOf(d: Device): { key: string; info: DeviceJoin } | null {
  const info = joins.value.get(d.id)
  if (!info) return null
  if (d.status === 'retired') {
    return info.state && (IN_DOMAIN_STATES.has(info.state) || info.state === 'left') ? { key: info.state, info } : null
  }
  // A PC that is leaving shows it even when the policy no longer targets it (Domain off ignores the policy).
  const leaving = info.leave_unsupported || LEAVE_STATES.has(info.state ?? '')
  if (!(info.enabled || leaving) || d.status !== 'active') return null
  // The name is another PC's domain account: its own badge, as the way out may be retiring that PC.
  return { key: info.name_taken ? 'name_taken' : (info.state ?? 'none'), info }
}
const joinLabel = (key: string) => tOr(`devices.join.${key}`, key)
/** The line under the badge: translated where SMP knows the case, else the server's (English) detail. */
const joinDetail = (j: { key: string; info: DeviceJoin }) => (j.key === 'name_taken' ? t('devices.join.name_taken_help') : j.info.error ?? '')
function joinTitle(d: Device): string {
  const j = joinOf(d)
  if (!j) return ''
  const parts = [joinLabel(j.key)]
  const detail = joinDetail(j)
  if (detail) parts.push(detail)
  if (j.info.next_attempt_at) parts.push(t('devices.join_next_try', { when: fmtDate(j.info.next_attempt_at) }))
  if (j.info.domain && j.key !== 'joined') parts.push(t('devices.join_domain', { domain: j.info.domain }))
  return parts.join('\n')
}
const canRetryJoin = (d: Device) => {
  const j = joinOf(d)
  return !!j && JOIN_RETRYABLE.includes(j.key) && can('domainjoin.manage', d.room_id)
}
const retryingJoin = ref(new Set<string>())
async function retryJoin(d: Device) {
  retryingJoin.value = new Set(retryingJoin.value).add(d.id)
  try {
    await api.post(`/domainjoin/devices/${d.id}/retry`)
    actionError.value = ''
  } catch (e) {
    actionError.value = errorText(e)
  } finally {
    const next = new Set(retryingJoin.value)
    next.delete(d.id)
    retryingJoin.value = next
  }
  loadJoin()
}

// A PC whose trust is broken: leave the domain and join again (two restarts; the server does the steps). Confirmed in a Modal.
const canRepair = (d: Device) => d.status === 'active' && joinOf(d)?.key === 'trust_broken' && can('domainjoin.manage', d.room_id)
const repairConfirm = ref<Device | null>(null)
async function repairTrust() {
  const d = repairConfirm.value
  if (!d) return
  repairConfirm.value = null
  retryingJoin.value = new Set(retryingJoin.value).add(d.id)
  try {
    await api.post(`/domainjoin/devices/${d.id}/repair`)
    actionError.value = ''
  } catch (e) {
    actionError.value = errorText(e)
  } finally {
    const next = new Set(retryingJoin.value)
    next.delete(d.id)
    retryingJoin.value = next
  }
  loadJoin()
}

// The agent holds a new join back for 30 minutes after the last one (JOIN_GUARD): a PC that is ready right after a
// join or leave looks stuck without a hint. The server has the time of the PC's last report only; that is close enough.
const JOIN_GUARD_MS = 30 * 60 * 1000
function waitsForGuard(d: Device): boolean {
  const j = joinOf(d)
  return j?.key === 'ready' && !!j.info.reported_at && serverNow() - new Date(j.info.reported_at).getTime() < JOIN_GUARD_MS
}

// A PC whose leave failed: ask it to try again (the agent also retries by itself, with a growing pause).
const canRetryLeave = (d: Device) => d.status === 'active' && joinOf(d)?.key === 'leave_failed' && canWriteDevice(d)
async function retryLeave(d: Device) {
  retryingJoin.value = new Set(retryingJoin.value).add(d.id)
  try {
    await api.post(`/domainjoin/devices/${d.id}/retry-leave`)
    actionError.value = ''
  } catch (e) {
    actionError.value = errorText(e)
  } finally {
    const next = new Set(retryingJoin.value)
    next.delete(d.id)
    retryingJoin.value = next
  }
  loadJoin()
}

// Force retire straight away (no Retire first): a PC in the domain that can't leave it, because its agent is too old
// (it doesn't report the domain_leave capability, online or not) or because it is off. The API accepts a force retire
// of any active device.
const canForce = (d: Device) => {
  const info = joins.value.get(d.id)
  return IN_DOMAIN_STATES.has(info?.state ?? '') && (info?.leave_capable === false || !isOnline(d.last_seen_at))
}

/** Back to the first page after a filter change; the [limit, offset] watcher loads it. */
function firstPage() {
  selected.clear()
  if (offset.value) offset.value = 0
  else load()
}

let debounce: number | undefined
watch(q, () => {
  window.clearTimeout(debounce)
  debounce = window.setTimeout(firstPage, 250)
})
watch(roomFilter, (v) => {
  router.replace({ query: v ? { room_id: v } : {} })
  firstPage()
})
// The search palette and dashboard link here with ?q= or ?room_id=, also while this page is open.
watch(
  () => route.query.q,
  (v) => {
    if (typeof v !== 'string') return
    q.value = v
    roomFilter.value = ''
    statusFilter.value = ''
    router.replace({ query: {} }) // so the same link works again after the search is edited
  },
)
watch(
  () => route.query.room_id,
  (v) => (roomFilter.value = typeof v === 'string' ? v : ''),
)
watch(statusFilter, firstPage)
// One watcher, so a page-size change (which also moves the offset) loads once.
watch([limit, offset], load)

onMounted(async () => {
  // Started before anything is awaited: leaving the page meanwhile must still stop them.
  document.addEventListener('visibilitychange', onVisibility)
  refresher = window.setInterval(refresh, REFRESH_MS)
  load()
  loadJoinRequests()
  // the agent version SMP offers: PCs on another one are about to update themselves
  if (canWrite.value) download.value = await api.get<AgentDownload>('/agent/download').catch(() => null)
  rooms.value = await api.get<Room[]>('/rooms').catch(() => [])
})
onBeforeUnmount(() => {
  window.clearInterval(refresher)
  document.removeEventListener('visibilitychange', onVisibility)
})

// Agents report every ~25 s (IP, room "by network", user, online), and new PCs ask
// to join: keep the page current while it's visible, like the home page does.
const REFRESH_MS = 10_000
let refresher: number | undefined
function refresh() {
  if (document.hidden) return
  load()
  loadJoinRequests()
}
const onVisibility = () => document.hidden || refresh()

// ---------------------------------------------------------------- create / edit
const edit = ref<Device | null>(null)
const open = ref(false)
const form = reactive({
  hostname: '',
  display_name: '',
  mac: '',
  room_id: '',
  room_mode: 'fixed' as 'fixed' | 'network',
  notes: '',
  status: 'pending' as DeviceStatus,
})
const formError = ref('')

function openEdit(d: Device | null) {
  edit.value = d
  Object.assign(form, {
    hostname: d?.hostname ?? '',
    display_name: d?.display_name ?? '',
    mac: d?.mac ?? '',
    room_id: d?.room_id ?? (roomFilter.value !== '__none' ? roomFilter.value : ''),
    room_mode: (d?.room_mode ?? 'fixed') as 'fixed' | 'network',
    notes: d?.notes ?? '',
    status: (d?.status ?? 'pending') as DeviceStatus,
  })
  formError.value = ''
  open.value = true
}

async function save() {
  actionError.value = ''
  const common = {
    display_name: form.display_name,
    mac: form.mac || null,
    room_id: form.room_id || null,
    notes: form.notes,
  }
  try {
    // A retired device's status only changes with Reactivate (the server refuses it here).
    if (edit.value) {
      const status = edit.value.status === 'retired' ? undefined : form.status
      await api.patch(`/devices/${edit.value.id}`, { ...common, status, room_mode: form.room_mode })
    }
    else await api.post('/devices', { ...common, hostname: form.hostname })
    open.value = false
    saved()
    load()
  } catch (e) {
    formError.value = errorText(e)
  }
}

async function resetIdentity(d: Device) {
  if (!(await ask(t('devices.confirm_reset_identity', { hostname: d.hostname }), { danger: true }))) return
  try {
    await api.post(`/agent/devices/${d.id}/reset-identity`)
    open.value = false
    load()
  } catch (e) {
    formError.value = errorText(e)
  }
}

// ---------------------------------------------------------------- the agent download (built into SMP)
const download = ref<AgentDownload | null>(null)
const downloadOpen = ref(false)
const copied = ref('')
// What an admin types on the PC. The server builds it (its address, and the building the
// PC is in, so the join request names it); until it answers, this server's own address.
const buildings = ref<Building[]>([])
const installBuilding = ref('')
const installInfo = ref<InstallCommand | null>(null)
const installError = ref('')
const installCommand = computed(() => installInfo.value?.command ?? `smp-agent.exe install --server ${window.location.host}`)
// A manager with several buildings has to say which one the PC is in.
const installNeedsBuilding = computed(() => !orgWide.value && !installBuilding.value)

async function loadInstallCommand() {
  installError.value = ''
  copied.value = ''
  installInfo.value = null
  if (installNeedsBuilding.value) return
  try {
    installInfo.value = await api.get<InstallCommand>('/agent/install-command', { building_id: installBuilding.value || undefined })
  } catch (e) {
    installError.value = errorText(e)
  }
}
watch(installBuilding, loadInstallCommand)
const verifyCommand = 'Get-FileHash .\\smp-agent.exe'

/** `d`'s agent-update badge, as a list of none or one (for v-for): about to update to the version SMP
 *  offers, or stopped trying it after it kept failing to come up (agentUpdate.ts). */
function updateBadges(d: Device): AgentUpdateBadge[] {
  const b = agentUpdateBadge(d, download.value?.available ? download.value.version : null)
  return b ? [b] : []
}

async function openDownload() {
  downloadOpen.value = true
  copied.value = ''
  installInfo.value = null
  installError.value = ''
  const [d, b] = await Promise.all([
    api.get<AgentDownload>('/agent/download').catch(() => null),
    api.get<Building[]>('/buildings').catch(() => []),
  ])
  download.value = d
  buildings.value = b
  // a manager with one building has nothing to choose
  const preset = !orgWide.value && b.length === 1 ? b[0]!.id : ''
  if (installBuilding.value === preset) await loadInstallCommand()
  else installBuilding.value = preset // the watcher loads it
}

async function copy(what: string, text: string) {
  if (await copyText(text)) copied.value = what
}

const fmtSize = (bytes: number | null | undefined) => (bytes ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : '')

// ---------------------------------------------------------------- join requests (agents asking to be managed)
const joinRequests = shallowRef<JoinRequest[]>([])
const joinPage = usePage(joinRequests, { key: 'devices.join_requests' })
const approving = ref<JoinRequest | null>(null)
const approveForm = reactive({
  as: 'new' as 'new' | 'existing',
  device_id: '',
  room_mode: 'fixed' as 'fixed' | 'network',
  room_id: '',
  replace_online: false,
})
const approveError = ref('')
// The suggested device (same MAC/hostname), preselected in "approve as an existing device".
const suggested = shallowRef<Device | null>(null)
/** Matches for the device picker: searched on the server, never the whole fleet. */
const searchDevices = (q: string, limit: number) => api.get<Page<Device>>('/devices', { q, limit })
const deviceLabel = (d: Device) =>
  `${d.hostname}${d.mac ? ` (${d.mac})` : ''}${d.id === approving.value?.suggested_device_id ? ' ★' : ''}`

// Machines an admin rejected: remembered by key and MAC until "allow again".
const rejected = shallowRef<JoinRequest[]>([])

async function loadJoinRequests() {
  if (!canWrite.value) return
  try {
    ;[joinRequests.value, rejected.value] = await Promise.all([
      api.get<JoinRequest[]>('/agent/join-requests'),
      api.get<JoinRequest[]>('/agent/join-requests/rejected'),
    ])
  } catch (e) {
    error.value = errorText(e)
  }
}

async function allowAgain(r: JoinRequest) {
  try {
    await api.post(`/agent/join-requests/${r.id}/allow`)
    actionError.value = ''
    loadJoinRequests()
  } catch (e) {
    actionError.value = errorText(e)
  }
}

// The device chosen in "approve as an existing device", to tell whether its own agent
// is online right now: then this request is more likely another machine pretending to
// be it (same hostname/MAC) than a reinstall, and replacing it needs a clear yes.
const chosen = shallowRef<Device | null>(null)
// The server found the chosen PC online (409 agent.device_online) although it looked offline here
// (its own clock decides): ask for the same yes.
const serverSaysOnline = ref(false)
watch(
  () => approveForm.device_id,
  async (id) => {
    chosen.value = !id ? null : id === suggested.value?.id ? suggested.value : await api.get<Device>(`/devices/${id}`).catch(() => null)
    approveForm.replace_online = false
    serverSaysOnline.value = false
  },
)
const chosenOnline = computed(
  () =>
    approveForm.as === 'existing' &&
    (serverSaysOnline.value || (!!chosen.value?.agent_id && isOnline(chosen.value.last_seen_at))),
)

async function openApprove(r: JoinRequest) {
  approving.value = r
  approveError.value = ''
  serverSaysOnline.value = false
  suggested.value = null
  if (r.suggested_device_id)
    suggested.value = await api.get<Device>(`/devices/${r.suggested_device_id}`).catch(() => null)
  Object.assign(approveForm, {
    // Not preselected when that PC is online: approving would cut it off (see above).
    as: r.suggested_device_id && !r.suggested_device_online ? 'existing' : 'new',
    device_id: r.suggested_device_id ?? '',
    room_mode: 'fixed',
    room_id: '',
    replace_online: false,
  })
}

async function approve() {
  actionError.value = ''
  const r = approving.value!
  const body: ApproveIn = {
    device_id: approveForm.as === 'existing' ? approveForm.device_id || null : null,
    room_mode: approveForm.room_mode,
    room_id: approveForm.room_mode === 'fixed' ? approveForm.room_id || null : null,
    replace_online: chosenOnline.value && approveForm.replace_online,
  }
  try {
    await api.post(`/agent/join-requests/${r.id}/approve`, body)
    approving.value = null
    loadJoinRequests()
    load()
  } catch (e) {
    approveError.value = errorText(e)
    if (e instanceof ApiError && e.code === 'agent.device_online') serverSaysOnline.value = true
  }
}

async function reject(r: JoinRequest) {
  if (!(await ask(t('devices.confirm_reject', { hostname: r.hostname }), { danger: true }))) return
  try {
    await api.post(`/agent/join-requests/${r.id}/reject`)
    actionError.value = ''
    loadJoinRequests()
  } catch (e) {
    actionError.value = errorText(e)
  }
}

// ---------------------------------------------------------------- retire / reactivate
// A domain PC is not retired at once: it leaves the domain first (retiring_at is set until then).
const RETIRE_ACTIONS = {
  retire: { path: 'retire', label: 'devices.retire', confirm: 'devices.confirm_retire' },
  force: { path: 'retire?force=true', label: 'devices.retire_force', confirm: 'devices.confirm_force_retire' },
  cancel: { path: 'cancel-retire', label: 'devices.retire_cancel', confirm: 'devices.confirm_cancel_retire' },
  reactivate: { path: 'reactivate', label: 'devices.reactivate', confirm: 'devices.confirm_reactivate' },
} as const
// The action waiting for the admin's confirmation (a Modal, like the Modules page).
const confirming = ref<{ d: Device; action: keyof typeof RETIRE_ACTIONS } | null>(null)
const lifecycle = (d: Device, action: keyof typeof RETIRE_ACTIONS) => (confirming.value = { d, action })
async function confirmLifecycle() {
  if (!confirming.value) return
  const { d, action } = confirming.value
  confirming.value = null
  try {
    await api.post(`/devices/${d.id}/${RETIRE_ACTIONS[action].path}`)
    actionError.value = ''
  } catch (e) {
    actionError.value = errorText(e)
  }
  load() // also refreshes the domain state
}

// Delete asks first (a Modal, not confirm()). An active device whose agent can uninstall is wiped: the PC leaves the
// domain, resets its DNS and removes its agent and files, and the device stays, "Uninstalling…", until the agent
// confirms. Any other device is deleted at once, and so is one whose wipe is already pending ("Remove now").
const removing = ref<Device | null>(null)
const canUninstall = (d: Device) => d.status === 'active' && !!d.agent_capabilities?.includes('uninstall')
const removeText = (d: Device) =>
  d.uninstall_requested_at
    ? 'devices.confirm_remove_now'
    : d.status !== 'active'
      ? 'devices.confirm_delete'
      : canUninstall(d)
        ? 'devices.confirm_delete_wipe'
        : 'devices.confirm_delete_old'
function remove(d: Device) {
  removing.value = d
}
async function confirmRemove() {
  if (!removing.value) return
  const d = removing.value
  removing.value = null
  try {
    await api.del(`/devices/${d.id}`)
    actionError.value = ''
    open.value = false
    load()
  } catch (e) {
    actionError.value = formError.value = errorText(e) // the edit dialog may cover the page
  }
}

// ---------------------------------------------------------------- effective policies
const policiesOf = ref<Device | null>(null)
const effective = ref<Record<string, unknown> | null>(null)

async function showPolicies(d: Device) {
  policiesOf.value = d
  effective.value = null
  try {
    effective.value = await api.get<Record<string, unknown>>(`/devices/${d.id}/effective-policies`)
  } catch (e) {
    effective.value = { error: errorText(e) }
  }
}
</script>

<template>
  <div class="page-head spread">
    <div>
      <h1>{{ t('nav./devices') }}</h1>
      <p>{{ t('devices.subtitle') }}</p>
    </div>
    <div v-if="canWrite" class="actions">
      <button class="ghost" @click="openDownload">{{ t('devices.download_agent') }}</button>
      <button @click="openEdit(null)">{{ t('devices.new') }}</button>
    </div>
  </div>

  <div class="toolbar">
    <div class="field">
      <label for="dev-filter-room">{{ t('common.room') }}</label>
      <select id="dev-filter-room" v-model="roomFilter">
        <option value="">{{ t('common.all_rooms') }}</option>
        <option value="__none">{{ t('devices.no_room') }}</option>
        <option v-for="r in rooms" :key="r.id" :value="r.id">{{ roomName(r.id) }}</option>
      </select>
    </div>
    <div class="field">
      <label for="dev-filter-status">{{ t('common.status') }}</label>
      <select id="dev-filter-status" v-model="statusFilter">
        <option value="">{{ t('common.all') }}</option>
        <option v-for="s in STATUS_FILTERS" :key="s" :value="s">{{ statusFilterLabel(s) }}</option>
      </select>
    </div>
    <div class="field">
      <label for="dev-filter-q">{{ t('common.search') }}</label>
      <input id="dev-filter-q" v-model="q" autocomplete="off" autocapitalize="none" :placeholder="t('devices.search_placeholder')" />
    </div>
    <ColumnPicker v-model="cols" :columns="columnChoices" />
  </div>

  <div v-if="error" class="alert err">{{ error }}</div>
  <div v-if="actionError" class="alert err">{{ actionError }}</div>

  <div v-if="selected.size" class="toolbar">
    <span>{{ t('common.selected', { count: selected.size }) }}</span>
    <button class="ghost small" @click="selected.clear()">{{ t('common.clear_selection') }}</button>
    <button class="small" @click="openMove">{{ t('devices.bulk_move') }}</button>
  </div>

  <!-- machines whose agent asks to be managed: compare the fingerprint with the PC's screen -->
  <div v-if="joinRequests.length" class="card">
    <h2>{{ t('devices.join_title', { count: joinRequests.length }) }}</h2>
    <p class="muted small">{{ t('devices.join_intro') }}</p>
    <div class="table-wrap">
      <table class="stack">
        <thead>
          <tr>
            <th>{{ t('devices.device') }}</th>
            <th>{{ t('rooms.building') }}</th>
            <th>MAC / IP</th>
            <th>OS</th>
            <th>{{ t('devices.fingerprint') }}</th>
            <th>{{ t('devices.requested') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in joinPage.rows" :key="r.id">
            <td><strong class="mono">{{ r.hostname }}</strong></td>
            <td :data-label="t('rooms.building')">
              <template v-if="r.building_name">{{ r.building_name }}</template>
              <!-- the installer named a building SMP doesn't know: show what it typed -->
              <span v-else-if="r.building_hint" class="muted" :title="t('devices.building_unmatched')">{{ r.building_hint }}</span>
              <template v-else>–</template>
            </td>
            <td class="mono nowrap" data-label="MAC / IP">
              {{ r.mac ?? '–' }}<br /><span class="muted">{{ r.ip ?? '' }}</span>
              <template v-if="r.observed_ip && r.observed_ip !== r.ip">
                <br /><span class="muted small" :title="t('devices.via_title')">{{ t('devices.via', { ip: r.observed_ip }) }}</span>
              </template>
            </td>
            <td class="muted small" data-label="OS">{{ [r.os_name, r.os_version].filter(Boolean).join(' ') || '–' }}</td>
            <td class="mono nowrap" :data-label="t('devices.fingerprint')">{{ r.fingerprint_display }}</td>
            <td class="small" :data-label="t('devices.requested')">{{ fmtRelative(r.created_at) }}</td>
            <td class="actions">
              <button class="small" @click="openApprove(r)">{{ t('devices.approve') }}</button>
              <button class="danger small" @click="reject(r)">{{ t('devices.reject') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
      <Pager v-model:offset="joinPage.offset" v-model:limit="joinPage.limit" :total="joinPage.total" />
    </div>
  </div>

  <!-- rejected machines can't ask again (not after an IP change or a reinstall either) -->
  <details v-if="rejected.length" class="card rejected">
    <summary>
      <strong>{{ t('devices.rejected_title', { count: rejected.length }) }}</strong>
      <span class="muted small"> · {{ t('devices.rejected_intro') }}</span>
    </summary>
    <div class="table-wrap">
      <table class="stack">
        <tbody>
          <tr v-for="r in rejected" :key="r.id">
            <td><strong class="mono">{{ r.hostname }}</strong></td>
            <td class="mono nowrap" data-label="MAC / IP">{{ r.mac ?? '–' }}<br /><span class="muted">{{ r.ip ?? '' }}</span></td>
            <td class="mono nowrap" :data-label="t('devices.fingerprint')">{{ r.fingerprint_display }}</td>
            <td class="small">{{ t('devices.rejected_when', { when: fmtRelative(r.rejected_at) }) }}</td>
            <td class="actions">
              <button class="ghost small" @click="allowAgain(r)">{{ t('devices.allow_again') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </details>

  <AgentRollout v-if="canAnywhere('agent.rollout.read')" :rooms="rooms" />

  <div class="card table-wrap">
    <table class="stack">
      <thead>
        <tr>
          <th v-if="canWrite"><input type="checkbox" :checked="allOnPageSelected" :disabled="!pageWritable.length" :aria-label="t('common.select_page')" @change="toggleAll" /></th>
          <th>{{ t('devices.device') }}</th>
          <th v-if="cols.includes('room')">{{ t('common.room') }}</th>
          <th v-if="cols.includes('net')">MAC / IP</th>
          <th v-if="cols.includes('status')">{{ t('common.status') }}</th>
          <th v-if="cols.includes('last_seen')">{{ t('devices.last_seen') }}</th>
          <th v-if="cols.includes('os')">OS</th>
          <th v-if="cols.includes('agent')">{{ t('devices.agent') }}</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="d in devices" :key="d.id">
          <td v-if="canWrite"><input v-if="canWriteDevice(d)" type="checkbox" :checked="selected.has(d.id)" :aria-label="t('common.select_row')" @change="toggleRow(d)" /></td>
          <td :data-label="t('devices.device')">
            <strong class="mono nowrap" :title="d.hostname">{{ d.hostname }}</strong>
            <br v-if="d.display_name" /><span class="muted small">{{ d.display_name }}</span>
            <template v-if="d.logged_in_user && isOnline(d.last_seen_at)">
              <br /><span class="muted small">👤 {{ d.logged_in_user }}</span>
              <span v-if="d.staff_session" class="badge info" :title="t('devices.staff_session_hint')">{{ t('classroom.staff_session') }}</span>
            </template>
          </td>
          <td v-if="cols.includes('room')" :data-label="t('common.room')">
            {{ roomName(d.room_id) }}
            <span v-if="d.room_mode === 'network'" class="badge info" :title="t('devices.room_network_title')">
              {{ t('devices.room_network_badge') }}
            </span>
          </td>
          <td v-if="cols.includes('net')" class="mono nowrap" data-label="MAC / IP">
            {{ d.mac ?? '–' }}<br /><span class="muted">{{ d.last_ip ?? '' }}</span>
            <span v-if="routeOf(d)" class="badge info" :title="routeOf(d)!.title">{{ routeOf(d)!.label }}</span>
            <template v-if="d.observed_ip && d.observed_ip !== d.last_ip">
              <br /><span class="muted small" :title="t('devices.via_title')">{{ t('devices.via', { ip: d.observed_ip }) }}</span>
            </template>
          </td>
          <td v-if="cols.includes('status')" :data-label="t('common.status')">
            <div class="badges">
              <span class="badge" :class="deviceStatusClass(d.status)">{{ deviceStatusLabel(d.status) }}</span>
              <span v-if="d.retiring_at && !d.uninstall_requested_at" class="badge warning" :title="t('devices.retiring')">{{ t('devices.retiring_short') }}</span>
              <span v-if="d.uninstall_requested_at" class="badge warning" :title="t(d.retiring_at ? 'devices.leaving_uninstalling_title' : 'devices.uninstalling_title')">{{ t(d.retiring_at ? 'devices.leaving_uninstalling' : 'devices.uninstalling') }}</span>
              <template v-if="joinOf(d)">
                <span class="badge" :class="d.status === 'retired' ? 'closed' : (JOIN_BADGE[joinOf(d)!.key] ?? '')" :title="joinTitle(d)">{{ joinLabel(joinOf(d)!.key) }}<template v-if="joinOf(d)!.info.repairing"> {{ t('devices.join_repairing') }}</template></span>
                <span v-if="joinOf(d)!.info.leave_unsupported" class="badge danger" :title="t('devices.join_leave_unsupported_title')">{{ t('devices.join_leave_unsupported') }}</span>
              </template>
              <span v-if="dnsOf(d)?.enabled" class="badge" :class="dnsBadge(dnsOf(d)!)" :title="dnsOf(d)!.reported?.error ?? ''">{{ dnsLabel(dnsOf(d)!) }}</span>
              <span v-if="dnsOf(d)?.unfiltered" class="badge warning" :title="t('devices.dns_unfiltered_hint')">{{ t('devices.dns_unfiltered') }}</span>
            </div>
            <div v-if="joinOf(d) && joinDetail(joinOf(d)!) && JOIN_SHOWS_ERROR.includes(joinOf(d)!.key)" class="muted small">{{ joinDetail(joinOf(d)!) }}</div>
            <div v-if="waitsForGuard(d)" class="muted small">{{ t('devices.join_guard_hint') }}</div>
          </td>
          <td v-if="cols.includes('last_seen')" :data-label="t('devices.last_seen')">
            <span class="nowrap"><span class="dot" :class="{ on: isOnline(d.last_seen_at) }"></span>{{ fmtRelative(d.last_seen_at) }}</span>
            <div v-if="tunnelOf(d)" class="badges">
              <span class="badge" :class="TUNNEL_BADGE[tunnelOf(d)!.state]" :title="tunnelText(d)">{{ tunnelShort(d) }}</span>
            </div>
          </td>
          <td v-if="cols.includes('os')" class="muted small" data-label="OS">
            {{ [d.os_name, d.os_version].filter(Boolean).join(' ') || '–' }}
          </td>
          <td v-if="cols.includes('agent')" class="muted small" :data-label="t('devices.agent')">
            <template v-if="d.agent_version">
              <span class="nowrap">{{ t('devices.agent_version', { version: d.agent_version }) }}</span>
              <span v-for="b in updateBadges(d)" :key="b.kind" class="badge" :class="b.kind === 'stopped' ? 'warning' : 'info'" :title="agentUpdateTitle(b)">
                {{ agentUpdateLabel(b) }}
              </span>
            </template>
            <template v-else>–</template>
          </td>
          <td class="actions">
            <button class="ghost small" @click="showPolicies(d)">{{ t('devices.policies') }}</button>
            <button v-if="canRetryJoin(d)" class="ghost small" :disabled="retryingJoin.has(d.id)" @click="retryJoin(d)">
              {{ t('devices.join_retry') }}
            </button>
            <button v-if="canRepair(d)" class="ghost small" :disabled="retryingJoin.has(d.id)" @click="repairConfirm = d">
              {{ t('devices.join_repair') }}
            </button>
            <button v-if="canRetryLeave(d)" class="ghost small" :disabled="retryingJoin.has(d.id)" @click="retryLeave(d)">
              {{ t('devices.leave_retry') }}
            </button>
            <template v-if="canWriteDevice(d)">
              <button class="ghost small" @click="openEdit(d)">{{ t('common.edit') }}</button>
              <button v-if="d.status === 'active' && !d.retiring_at" class="ghost small" @click="lifecycle(d, 'retire')">{{ t('devices.retire') }}</button>
              <button v-if="d.status === 'active' && !d.retiring_at && canForce(d)" class="danger small" @click="lifecycle(d, 'force')">{{ t('devices.retire_force') }}</button>
              <template v-if="d.status === 'active' && d.retiring_at">
                <button class="ghost small" @click="lifecycle(d, 'cancel')">{{ t('devices.retire_cancel') }}</button>
                <button v-if="!d.uninstall_requested_at" class="danger small" @click="lifecycle(d, 'force')">{{ t('devices.retire_force') }}</button>
              </template>
              <button v-if="d.status === 'retired'" class="ghost small" @click="lifecycle(d, 'reactivate')">{{ t('devices.reactivate') }}</button>
            </template>
          </td>
        </tr>
        <tr v-if="!devices.length">
          <td :colspan="colCount" class="empty">{{ t('devices.empty') }}</td>
        </tr>
      </tbody>
    </table>
    <Pager v-model:offset="offset" v-model:limit="limit" :total="total" />
  </div>

  <Modal v-if="open" :title="edit ? t('devices.edit_title', { hostname: edit.hostname }) : t('devices.new_title')" @close="open = false">
    <form class="stack" @submit.prevent="save">
      <div v-if="formError" class="alert err">{{ formError }}</div>
      <div class="row">
        <div class="field">
          <label for="dev-hostname">{{ t('devices.hostname') }}</label>
          <input id="dev-hostname" v-model="form.hostname" :disabled="!!edit" required class="mono" placeholder="LAB1-PC01" autocomplete="off" autocapitalize="none" spellcheck="false" />
        </div>
        <div class="field">
          <label for="dev-display-name">{{ t('common.display_name') }}</label>
          <input id="dev-display-name" v-model="form.display_name" maxlength="50" autocomplete="off" :placeholder="t('devices.display_name_placeholder')" />
        </div>
      </div>
      <div class="row">
        <div class="field">
          <label for="dev-mac">{{ t('devices.mac') }}</label>
          <input id="dev-mac" v-model="form.mac" class="mono" placeholder="aa:bb:cc:dd:ee:ff" autocomplete="off" autocapitalize="none" spellcheck="false" />
        </div>
        <div class="field">
          <label for="dev-room">{{ t('common.room') }}</label>
          <select id="dev-room" v-model="form.room_id" :disabled="form.room_mode === 'network'" :required="!orgWide && form.room_mode !== 'network'">
            <option v-if="orgWide" value="">{{ t('devices.none') }}</option>
            <option v-else value="" disabled>{{ t('policies.choose') }}</option>
            <option v-for="r in writableRooms" :key="r.id" :value="r.id">{{ roomName(r.id) }}</option>
          </select>
        </div>
      </div>
      <div v-if="edit?.agent_id" class="field">
        <label for="dev-room-mode">{{ t('devices.room_assignment') }}</label>
        <select id="dev-room-mode" v-model="form.room_mode">
          <option value="fixed">{{ t('devices.room_fixed') }}</option>
          <option value="network">{{ t('devices.room_network') }}</option>
        </select>
      </div>
      <div v-if="edit?.agent_id" class="field">
        <label>{{ t('devices.agent') }}</label>
        <span class="small">
          <span class="mono">{{ fmtFingerprint(edit.agent_id) }}</span> · v{{ edit.agent_version ?? '?' }}
          <span v-for="b in updateBadges(edit)" :key="b.kind" class="badge" :class="b.kind === 'stopped' ? 'warning' : 'info'" :title="agentUpdateTitle(b)">
            {{ agentUpdateLabel(b) }}
          </span>
          <template v-if="edit.logged_in_user && isOnline(edit.last_seen_at)"> · 👤 {{ edit.logged_in_user }}
            <span v-if="edit.staff_session" class="badge info" :title="t('devices.staff_session_hint')">{{ t('classroom.staff_session') }}</span></template>
        </span>
        <div><button type="button" class="danger small" @click="resetIdentity(edit)">{{ t('devices.reset_identity') }}</button></div>
      </div>
      <div v-if="edit && tunnelOf(edit)" class="field">
        <label>{{ t('devices.tunnel') }}</label>
        <span class="small">
          <span class="badge" :class="TUNNEL_BADGE[tunnelOf(edit)!.state]">{{ tunnelText(edit) }}</span>
          <template v-if="tunnelOf(edit)!.info.address"> · <span class="mono">{{ tunnelOf(edit)!.info.address }}</span></template>
        </span>
      </div>
      <div v-if="edit && dnsOf(edit)?.enabled" class="field">
        <label>{{ t('devices.dns') }}</label>
        <span class="small">
          <span class="badge" :class="dnsBadge(dnsOf(edit)!)">{{ dnsLabel(dnsOf(edit)!) }}</span>
          <span v-if="dnsOf(edit)!.unfiltered" class="badge warning" :title="t('devices.dns_unfiltered_hint')">{{ t('devices.dns_unfiltered') }}</span>
          <template v-if="dnsOf(edit)!.reported?.error"> · {{ dnsOf(edit)!.reported!.error }}</template>
          <template v-if="dnsBrowserProblem(dnsOf(edit)!)">
            · {{ t('devices.dns_browser_list_problem', { problem: dnsBrowserProblem(dnsOf(edit)!) }) }}</template>
        </span>
      </div>
      <div v-if="edit" class="field">
        <label for="dev-status">{{ t('common.status') }}</label>
        <!-- "retired" is set by Retire / Reactivate only (the server refuses it here) -->
        <select v-if="edit.status === 'retired'" id="dev-status" disabled>
          <option>{{ deviceStatusLabel('retired') }}</option>
        </select>
        <select v-else id="dev-status" v-model="form.status">
          <option value="pending">{{ deviceStatusLabel('pending') }}</option>
          <option value="active">{{ deviceStatusLabel('active') }}</option>
        </select>
        <span v-if="edit.status === 'retired'" class="muted small">{{ t('devices.status_retired_hint') }}</span>
      </div>
      <div class="field">
        <label for="dev-notes">{{ t('devices.notes') }}</label>
        <textarea id="dev-notes" v-model="form.notes" style="min-height: 60px"></textarea>
      </div>
      <div class="modal-foot">
        <button v-if="edit && canWriteDevice(edit)" type="button" class="danger delete-device" @click="remove(edit)">{{ edit.uninstall_requested_at ? t('devices.remove_now') : t('common.delete') }}</button>
        <button type="button" class="ghost" @click="open = false">{{ t('common.cancel') }}</button>
        <button>{{ t('common.save') }}</button>
      </div>
    </form>
  </Modal>

  <Modal v-if="confirming" :title="t(RETIRE_ACTIONS[confirming.action].label)" @close="confirming = null">
    <div class="stack">
      <p>{{ t(RETIRE_ACTIONS[confirming.action].confirm, { hostname: confirming.d.hostname }) }}</p>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="confirming = null">{{ t('common.cancel') }}</button>
        <button type="button" :class="{ danger: confirming.action !== 'reactivate' }" @click="confirmLifecycle">
          {{ t(RETIRE_ACTIONS[confirming.action].label) }}
        </button>
      </div>
    </div>
  </Modal>

  <Modal v-if="moving" :title="t('devices.bulk_move_title', { count: selected.size })" @close="moving = false">
    <form class="stack" @submit.prevent="moveSelected">
      <select v-model="moveRoom" :required="!orgWide" :aria-label="t('common.room')">
        <option v-if="orgWide" value="">{{ t('devices.none') }}</option>
        <option v-for="r in writableRooms" :key="r.id" :value="r.id">{{ roomName(r.id) }}</option>
      </select>
      <p v-if="moveBusy" class="muted">{{ t('common.bulk_progress', { done: moveDone, count: moveTotal }) }}</p>
      <div v-if="moveErrors.length" class="alert err">
        {{ t('common.bulk_failed', { count: moveErrors.length }) }}
        <ul><li v-for="m in moveErrors" :key="m">{{ m }}</li></ul>
      </div>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="moving = false">{{ t('common.cancel') }}</button>
        <button type="submit" :disabled="moveBusy || !selected.size">{{ t('devices.bulk_move') }}</button>
      </div>
    </form>
  </Modal>

  <Modal v-if="removing" :title="t('common.delete')" @close="removing = null">
    <div class="stack">
      <p>{{ t(removeText(removing), { hostname: removing.hostname }) }}</p>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="removing = null">{{ t('common.cancel') }}</button>
        <button type="button" class="danger" @click="confirmRemove">{{ removing.uninstall_requested_at ? t('devices.remove_now') : t('common.delete') }}</button>
      </div>
    </div>
  </Modal>

  <Modal v-if="repairConfirm" :title="t('devices.join_repair')" @close="repairConfirm = null">
    <div class="stack">
      <p>{{ t('devices.join_repair_confirm', { hostname: repairConfirm.hostname }) }}</p>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="repairConfirm = null">{{ t('common.cancel') }}</button>
        <button type="button" class="danger" @click="repairTrust">{{ t('devices.join_repair') }}</button>
      </div>
    </div>
  </Modal>

  <Modal v-if="policiesOf" :title="t('devices.effective_title', { hostname: policiesOf.hostname })" wide @close="policiesOf = null">
    <p class="muted small">{{ t('devices.effective_intro') }}</p>
    <p v-if="effective && !Object.keys(effective).length" class="empty">{{ t('devices.no_effective') }}</p>
    <pre v-else class="json">{{ effective ? JSON.stringify(effective, null, 2) : t('common.loading') }}</pre>
  </Modal>

  <Modal v-if="approving" :title="t('devices.approve_title', { hostname: approving.hostname })" @close="approving = null">
    <form class="stack" @submit.prevent="approve">
      <div v-if="approveError" class="alert err">{{ approveError }}</div>
      <div class="field">
        <label>{{ t('devices.fingerprint') }}</label>
        <span class="mono" style="font-size: 20px; letter-spacing: 0.05em">{{ approving.fingerprint_display }}</span>
        <span class="muted small">{{ t('devices.compare_fingerprint') }}</span>
      </div>
      <div v-if="approving.suggested_device_online" class="alert err">
        {{ t('devices.online_lookalike', { hostname: suggested?.hostname ?? approving.hostname }) }}
      </div>
      <div class="field">
        <label>{{ t('devices.approve_as') }}</label>
        <label class="check"><input v-model="approveForm.as" type="radio" value="new" /> {{ t('devices.approve_new') }}</label>
        <label class="check"><input v-model="approveForm.as" type="radio" value="existing" /> {{ t('devices.approve_existing') }}</label>
        <RemotePicker
          v-if="approveForm.as === 'existing'"
          v-model="approveForm.device_id"
          :search="searchDevices"
          :label="deviceLabel"
          :initial="suggested"
          required
        />
        <span v-if="approveForm.as === 'existing'" class="muted small">{{ t('devices.approve_existing_hint') }}</span>
        <label v-if="chosenOnline" class="check replace-online">
          <input v-model="approveForm.replace_online" type="checkbox" required />
          {{ t('devices.replace_online', { hostname: chosen?.hostname ?? '' }) }}
        </label>
      </div>
      <div class="field">
        <label>{{ t('devices.room_mode') }}</label>
        <label class="check"><input v-model="approveForm.room_mode" type="radio" value="fixed" /> {{ t('devices.room_fixed') }}</label>
        <select v-if="approveForm.room_mode === 'fixed'" v-model="approveForm.room_id" :required="!orgWide">
          <option v-if="orgWide" value="">{{ approveForm.as === 'existing' ? t('devices.room_keep') : t('devices.none') }}</option>
          <option v-else value="" disabled>{{ t('policies.choose') }}</option>
          <option v-for="r in writableRooms" :key="r.id" :value="r.id">{{ roomName(r.id) }}</option>
        </select>
        <label class="check"><input v-model="approveForm.room_mode" type="radio" value="network" /> {{ t('devices.room_network') }}</label>
      </div>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="approving = null">{{ t('common.cancel') }}</button>
        <button>{{ t('devices.approve') }}</button>
      </div>
    </form>
  </Modal>

  <Modal v-if="downloadOpen" :title="t('devices.download_title')" wide @close="downloadOpen = false">
    <p v-if="!download" class="muted">{{ t('common.loading') }}</p>
    <div v-else-if="!download.available" class="alert err">{{ t('devices.download_missing') }}</div>
    <div v-else class="stack">
      <div class="spread">
        <a class="button" :href="download.url" download>⬇ smp-agent.exe</a>
        <span class="muted small">
          {{ t('devices.download_version', { version: download.version ?? '?' }) }} · {{ fmtSize(download.size) }}
        </span>
      </div>
      <ol class="steps">
        <li>{{ t('devices.download_step_copy') }}</li>
        <li>
          {{ t('devices.download_step_install') }}
          <div v-if="buildings.length" class="field" style="margin-top: 6px">
            <label>{{ t('rooms.building') }}</label>
            <select v-model="installBuilding">
              <option v-if="orgWide" value="">{{ t('devices.install_no_building') }}</option>
              <option v-else value="" disabled>{{ t('policies.choose') }}</option>
              <option v-for="b in buildings" :key="b.id" :value="b.id">{{ b.name }}</option>
            </select>
            <span class="muted small">{{ t('devices.install_building_hint') }}</span>
          </div>
          <div v-if="installError" class="alert err">{{ installError }}</div>
          <div v-if="installNeedsBuilding" class="muted small">{{ t('devices.install_choose_building') }}</div>
          <div v-else class="cmd">
            <code class="mono">{{ installCommand }}</code>
            <button class="ghost small" @click="copy('install', installCommand)">
              {{ copied === 'install' ? t('common.copied') : t('common.copy') }}
            </button>
          </div>
        </li>
        <li>{{ t('devices.download_step_approve') }}</li>
      </ol>
      <div class="field">
        <label>SHA-256</label>
        <code class="mono small sha">{{ download.sha256 }}</code>
        <span class="muted small">
          {{ t('devices.download_verify') }}
          <code class="mono">{{ verifyCommand }}</code>
        </span>
      </div>
    </div>
  </Modal>
</template>

<style scoped>
.badges {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.badges + .badges,
.nowrap + .badges {
  margin-top: 4px;
}
.delete-device {
  margin-right: auto;
}
.steps {
  margin: 0;
  padding-left: 20px;
  display: grid;
  gap: 10px;
}
.cmd {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 6px;
}
.cmd code {
  flex: 1;
  padding: 6px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow-x: auto;
  white-space: nowrap;
}
.sha {
  word-break: break-all;
}
.replace-online {
  margin-top: 6px;
  padding: 8px 10px;
  border: 1px solid var(--danger, #e5484d);
  border-radius: 8px;
}
details.rejected summary {
  cursor: pointer;
}
a.button {
  /* a link that looks like the primary button (main-style.css, button) */
  display: inline-block;
  background: var(--accent);
  color: var(--on-accent);
  border-radius: 8px;
  padding: 9px 14px;
  text-decoration: none;
}
a.button:hover {
  filter: brightness(1.1);
}
</style>