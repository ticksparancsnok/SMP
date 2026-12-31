<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { api, errorText } from '../api/client'
import { ask, saved, undoable } from '../notify'
import type { Assignment, Building, Device, Group, Page, Policy, Room, Schedule, TargetType, User } from '../api/types'
import DateTimeField from '../components/DateTimeField.vue'
import Modal from '../components/Modal.vue'
import Pager from '../components/Pager.vue'
import RegistryItems from '../components/RegistryItems.vue'
import RemotePicker from '../components/RemotePicker.vue'
import SchemaForm from '../components/SchemaForm.vue'
import {
  DAY_INDEXES,
  dayLabel,
  describeWindows,
  fmtDate,
  fromLocalInput,
  groupLabels,
  moduleTitle,
  roomLabels,
  TARGET_TYPES,
  targetApplies,
  targetTypeLabel,
} from '../format'
import { t, tOr } from '../i18n'
import { usePage } from '../paging'
import { dataFitsSchema, extraKeys, isSimpleSchema, schemaDefaults } from '../policySchema'
import { scheduleActive } from '../schedule'
import { serverNow } from '../serverClock'
import { can, canAnywhere, canInBuilding, hasModule, session } from '../session'

const route = useRoute()
const tab = computed(() => (route.query.tab as string) || 'assignments')
const TABS = ['assignments', 'policies', 'schedules'] as const

// shallowRef avoids deep-proxying overhead on potentially large datasets
const policies = shallowRef<Policy[]>([])
const schedules = shallowRef<Schedule[]>([])
const assignments = shallowRef<Assignment[]>([])
const removing = new Set<string>() // deletes that wait for their Undo: a reload meanwhile doesn't bring them back
// Rooms and groups (small lists) are only needed by the assignment dialog: loaded when
// it first opens. Devices and users are searched on the server there (RemotePicker).
const rooms = shallowRef<Room[]>([])
const groups = shallowRef<Group[]>([])
const buildings = shallowRef<Building[]>([])
// Two buildings may each have a room or a class of the same name: such ones are told apart by their buildings.
const roomLabel = computed(() => roomLabels(rooms.value))
const groupLabel = computed(() => groupLabels(groups.value, buildings.value))
let targetsLoaded = false
const error = ref('')

// A manager writes the policies and schedules of their buildings (the permission exists
// per building); school-wide ones (no building) need the school-wide permission.
const canWrite = computed(() => canAnywhere('core.policies.write'))
const orgWide = computed(() => can('core.policies.write'))
const canEditOwner = (buildingId: string | null | undefined) =>
  buildingId ? canInBuilding('core.policies.write', buildingId) : orgWide.value
const buildingName = (id: string | null | undefined) => (id ? (buildings.value.find((b) => b.id === id)?.name ?? '?') : t('policies.school_wide'))
/** Owners to offer: all buildings for school-wide writers (plus "school-wide"), else the manager's own. */
const ownerBuildings = computed(() =>
  buildings.value.filter((b) => orgWide.value || canInBuilding('core.policies.write', b.id)),
)
const canAssign = computed(() => canAnywhere('core.policies.assign'))
// Policy kinds = modules that declare a policy schema (dns, software, classroom, ...).
const kinds = computed(() => session.modules.filter((m) => m.policy_schema))
// A kind with its own permission (registry) is for those who hold it: others don't create or assign it.
const kindAllowed = (kind: string) => {
  const perm = session.modules.find((m) => m.name === kind)?.policy_permission
  return !perm || can(perm)
}
const ownPermission = (kind: string) => !!session.modules.find((m) => m.name === kind)?.policy_permission
const newKinds = computed(() => kinds.value.filter((k) => kindAllowed(k.name)))
const assignable = computed(() => policies.value.filter((p) => kindAllowed(p.kind)))

// ---------------------------------------------------------------- filtering & paging
const searchQuery = ref((route.query.q as string) || '')

// Each tab has its own filter text; start the new tab unfiltered.
watch(tab, () => {
  searchQuery.value = ''
})
// A link with ?q= (the search palette) fills the filter.
watch(
  () => route.query.q,
  (q) => {
    searchQuery.value = (q as string) || ''
  },
)

const filteredAssignments = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return assignments.value
  return assignments.value.filter((a) => {
    const p = policyOf(a.policy_id)
    return (
      (p?.name.toLowerCase().includes(q)) ||
      (p?.kind.toLowerCase().includes(q)) ||
      (a.label?.toLowerCase().includes(q)) ||
      (targetName(a).toLowerCase().includes(q))
    )
  })
})

const filteredPolicies = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return policies.value
  return policies.value.filter((p) =>
    p.name.toLowerCase().includes(q) ||
    p.kind.toLowerCase().includes(q) ||
    (p.description && p.description.toLowerCase().includes(q))
  )
})

const filteredSchedules = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return schedules.value
  return schedules.value.filter((s) =>
    s.name.toLowerCase().includes(q) ||
    s.timezone.toLowerCase().includes(q)
  )
})

// Only the visible page of each tab is rendered.
const assignmentPage = usePage(filteredAssignments, { key: 'policies.assignments', resetOn: [searchQuery] })
const policyPage = usePage(filteredPolicies, { key: 'policies.policies', resetOn: [searchQuery] })
const schedulePage = usePage(filteredSchedules, { key: 'policies.schedules', resetOn: [searchQuery] })
// ---------------------------------------------------------------- end pagination

let assignmentsLoaded = false
let loadedAt = 0 // when the assignments were last asked for

async function load() {
  try {
    ;[policies.value, schedules.value] = await Promise.all([
      api.get<Policy[]>('/policies'),
      api.get<Schedule[]>('/schedules'),
    ])
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  }
  // Assignments: only once their tab has been shown (then kept fresh).
  if (assignmentsLoaded || tab.value === 'assignments') await loadAssignments()
}

async function loadAssignments() {
  loadedAt = serverNow()
  try {
    const all = await api.get<Assignment[]>('/policy-assignments')
    assignments.value = all.filter((x) => !removing.has(x.id))
    assignmentsLoaded = true
    now.value = serverNow()
  } catch (e) {
    error.value = errorText(e)
  }
}
watch(tab, (v) => v === 'assignments' && !assignmentsLoaded && loadAssignments())

// "In effect" follows the clock (the server's): a lesson-time schedule turns it on and off,
// an exam override's end turns it off, while the page stays open.
const now = ref(serverNow())
let clock: number | undefined
onMounted(() => {
  load()
  // Names of the owner buildings (small list, scoped by the server).
  api.get<Building[]>('/buildings').then((b) => (buildings.value = b)).catch(() => {})
  clock = window.setInterval(() => {
    now.value = serverNow()
    // Only the server knows the timetable: ask again whether the lessons that assignments wait for are on.
    if (tab.value === 'assignments' && now.value - loadedAt > 60_000 && assignments.value.some((a) => a.during_lessons)) void loadAssignments()
  }, 15_000)
})
onBeforeUnmount(() => window.clearInterval(clock))

/** Target names come with the assignments (server-side, limited to what we may read). */
function targetName(a: Assignment): string {
  if (a.target_type === 'org') return targetTypeLabel('org')
  // A room or class of a name another building has too: with its building, once the pickers' lists are loaded.
  const labels = a.target_type === 'room' ? roomLabel.value : a.target_type === 'group' ? groupLabel.value : null
  return (a.target_id && labels?.get(a.target_id)) || (a.target_name ?? a.target_id ?? '')
}
const policyById = computed(() => new Map(policies.value.map((p) => [p.id, p])))
const scheduleById = computed(() => new Map(schedules.value.map((s) => [s.id, s])))
const policyOf = (id: string) => policyById.value.get(id)
const scheduleName = (id: string | null | undefined) => (id ? scheduleById.value.get(id)?.name : undefined)
/** When an assignment applies: its schedule, "during lessons", both, or '–' for always. */
const whenText = (a: Assignment) =>
  [
    scheduleName(a.schedule_id),
    a.during_lessons &&
      (a.lesson_group_id ? t('policies.during_lessons_of', { group: a.lesson_group_name ?? '?' }) : t('policies.during_lessons')),
  ]
    .filter(Boolean)
    .join(' + ') || '–'

/** The same rule as the server (smp/core/policy.py): enabled, within its period, inside a window of its schedule, and
 *  a lesson on when it applies only during lessons (the server says so: lesson_on). */
function isActiveNow(a: Assignment): boolean {
  const at = now.value
  if (!a.enabled || (a.starts_at && Date.parse(a.starts_at) > at) || (a.ends_at && Date.parse(a.ends_at) <= at)) return false
  if (a.during_lessons && !a.lesson_on) return false
  if (!a.schedule_id) return true
  const s = scheduleById.value.get(a.schedule_id)
  return !!s && scheduleActive(s, at)
}

async function del(path: string, what: string) {
  if (!(await ask(t('common.confirm_delete', { what }), { danger: true }))) return
  try {
    await api.del(path)
    load()
  } catch (e) {
    error.value = errorText(e)
  }
}

// An assignment is deleted with Undo instead of a question.
function delAssignment(a: Assignment) {
  const what = t('policies.the_assignment')
  undoable(t('common.removed', { what: what.charAt(0).toUpperCase() + what.slice(1) }), {
    hide() {
      removing.add(a.id)
      assignments.value = assignments.value.filter((x) => x.id !== a.id)
    },
    restore() {
      removing.delete(a.id)
      void loadAssignments()
    },
    commit: async () => {
      await api.del(`/policy-assignments/${a.id}`)
      load()
    },
  })
}

// ---------------------------------------------------------------- policy dialog
const policyDlg = ref<{ policy: Policy | null } | null>(null)
type PolicyData = Record<string, unknown>
const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) // data is JSON; also safe on reactive proxies
// `data` is the raw JSON text (JSON mode); `fields` is the same data as an object (form
// mode, edited by SchemaForm). `mode` says which of the two is current.
const pForm = reactive({
  kind: '',
  name: '',
  description: '',
  data: '{}',
  building_id: '',
  mode: 'json' as 'form' | 'json',
  fields: {} as PolicyData,
})
const pError = ref('')
/** The data as it was stored (or last parsed from the JSON text), and the form fields built from it. */
let pOriginal: PolicyData = {}
let pInitial = ''
/** Per-kind explanation under the type selector (policies.kind_help.<kind>), when there is one. */
const kindHelp = computed(() => tOr(`policies.kind_help.${pForm.kind}`, ''))
/** The selected kind's policy schema; a form is offered only when SchemaForm can render all of it. */
const kindSchema = computed(() => kinds.value.find((k) => k.name === pForm.kind)?.policy_schema ?? null)
const isRegistry = computed(() => pForm.kind === 'registry')
const formPossible = computed(() => isRegistry.value || isSimpleSchema(kindSchema.value))
/** Does `data` fit the kind's form? The registry form takes {items: [...]}. */
const fitsForm = (data: unknown) =>
  isRegistry.value ? typeof data === 'object' && data !== null && Array.isArray((data as PolicyData).items ?? []) : dataFitsSchema(kindSchema.value, data)
const formExtras = computed(() => (pForm.mode === 'form' ? extraKeys(kindSchema.value, pForm.fields) : []))

/** A new policy or schedule: school-wide for school-wide writers, else the manager's only building. */
const defaultOwner = () => (!orgWide.value && ownerBuildings.value.length === 1 ? ownerBuildings.value[0]!.id : '')

/** Show `stored` in the form when the kind has one and the data fits it, else as JSON.
 *  The form starts from the schema's defaults under the stored values, so a missing key
 *  shows what the module will use. Keys the schema doesn't know stay in the data. */
function loadData(stored: PolicyData) {
  pOriginal = stored
  pForm.data = JSON.stringify(stored, null, 2)
  if (formPossible.value && fitsForm(stored)) {
    pForm.fields = isRegistry.value ? { items: clone(stored.items ?? []) } : { ...schemaDefaults(kindSchema.value), ...clone(stored) }
    pInitial = JSON.stringify(pForm.fields)
    pForm.mode = 'form'
  } else {
    pForm.fields = {}
    pForm.mode = 'json'
  }
}

/** What to save from the form: the stored data itself while no field was touched, so
 *  opening and saving a policy never rewrites it. */
function currentFormData(): PolicyData {
  return JSON.stringify(pForm.fields) === pInitial ? pOriginal : pForm.fields
}

function setMode(to: 'form' | 'json') {
  if (to === pForm.mode) return
  pError.value = ''
  if (to === 'json') {
    pForm.data = JSON.stringify(currentFormData(), null, 2)
    pForm.mode = 'json'
    return
  }
  // Back to the form: the JSON text must parse and fit, otherwise stay (nothing is lost).
  let parsed: unknown
  try {
    parsed = JSON.parse(pForm.data)
  } catch {
    pError.value = t('policies.invalid_json')
    return
  }
  if (!fitsForm(parsed)) {
    pError.value = t('policies.json_not_form')
    return
  }
  loadData(parsed as PolicyData)
}

/** The user picked another kind of a new policy: start from that kind's defaults. */
function onKindChange(kind: string) {
  pForm.kind = kind
  pError.value = ''
  loadData({})
}

function openPolicy(p: Policy | null) {
  Object.assign(pForm, {
    kind: p?.kind ?? newKinds.value[0]?.name ?? '',
    name: p?.name ?? '',
    description: p?.description ?? '',
    building_id: p ? (p.building_id ?? '') : defaultOwner(),
  })
  loadData((p?.data ?? {}) as PolicyData)
  pError.value = ''
  policyDlg.value = { policy: p }
}

// A copy opens as a new policy (Save = POST); the assignments are not copied.
function copyPolicy(p: Policy) {
  openPolicy(p)
  const over = t('policies.copy_name', { name: p.name }).length - 50 // the server's name limit
  pForm.name = t('policies.copy_name', { name: over > 0 ? p.name.slice(0, -over).trimEnd() : p.name })
  pForm.building_id = canEditOwner(p.building_id) ? (p.building_id ?? '') : defaultOwner()
  policyDlg.value = { policy: null }
}

async function savePolicy() {
  let data: unknown
  if (pForm.mode === 'form') {
    data = currentFormData()
  } else {
    try {
      data = JSON.parse(pForm.data)
    } catch {
      pError.value = t('policies.invalid_json')
      return
    }
  }
  try {
    const p = policyDlg.value!.policy
    const building_id = pForm.building_id || null // null = school-wide
    if (p) await api.patch(`/policies/${p.id}`, { name: pForm.name, description: pForm.description, data, building_id })
    else await api.post('/policies', { kind: pForm.kind, name: pForm.name, description: pForm.description, data, building_id })
    policyDlg.value = null
    saved()
    load()
  } catch (e) {
    pError.value = errorText(e)
  }
}

// ---------------------------------------------------------------- schedule dialog
interface WindowForm {
  days: number[]
  start: string
  end: string
}
const scheduleDlg = ref<{ schedule: Schedule | null } | null>(null)
const sForm = reactive({ name: '', timezone: '', windows: [] as WindowForm[], building_id: '' })
/** A new schedule's timezone: the one the school's schedules use, else this browser's. */
function defaultTimezone(): string {
  const counts = new Map<string, number>()
  for (const s of schedules.value) counts.set(s.timezone, (counts.get(s.timezone) ?? 0) + 1)
  const common = [...counts].sort((a, b) => b[1] - a[1])[0]?.[0]
  if (common) return common
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'Europe/Budapest'
  } catch {
    return 'Europe/Budapest'
  }
}
const sError = ref('')

function openSchedule(s: Schedule | null) {
  Object.assign(sForm, {
    name: s?.name ?? '',
    timezone: s?.timezone ?? defaultTimezone(),
    building_id: s ? (s.building_id ?? '') : defaultOwner(),
    windows: (s?.windows as WindowForm[] | undefined)?.map((w) => ({ ...w, days: [...w.days] })) ?? [
      { days: [0, 1, 2, 3, 4], start: '08:00', end: '08:45' },
    ],
  })
  sError.value = ''
  scheduleDlg.value = { schedule: s }
}

function toggleDay(w: WindowForm, d: number) {
  w.days = w.days.includes(d) ? w.days.filter((x) => x !== d) : [...w.days, d].sort()
}

async function saveSchedule() {
  try {
    const s = scheduleDlg.value!.schedule
    const body = { ...sForm, building_id: sForm.building_id || null } // null = school-wide
    if (s) await api.put(`/schedules/${s.id}`, body)
    else await api.post('/schedules', body)
    scheduleDlg.value = null
    saved()
    load()
  } catch (e) {
    sError.value = errorText(e)
  }
}

// ---------------------------------------------------------------- assignment dialog
const assignOpen = ref(false)
// The exam preset offers only DNS policies (block / allow-only lists): the other kinds make no sense for an exam.
const examMode = ref(false)
const dnsPolicies = computed(() => policies.value.filter((p) => p.kind === 'dns'))
const aForm = reactive({
  policy_id: '',
  target_type: 'room' as TargetType,
  target_id: '',
  schedule_id: '',
  during_lessons: false,
  lesson_group_id: '',
  priority: 0,
  starts_at: '',
  ends_at: '',
  label: '',
})
/** One class's lessons can be picked for computers; a group or a user target is about their own lessons anyway. */
const lessonGroupApplies = computed(() => aForm.during_lessons && aForm.target_type !== 'group' && aForm.target_type !== 'user')
const aError = ref('')
/** Per-kind note by the priority field (policies.assign_help.<kind>): priority beats specificity. */
const assignHelp = computed(() => tOr(`policies.assign_help.${policyOf(aForm.policy_id)?.kind ?? ''}`, ''))

// Rooms and groups: a plain select. Devices and users can number in the thousands:
// RemotePicker searches them on the server (also limited to what we may read there).
const targetOptions = computed<{ id: string; name: string }[]>(() => {
  switch (aForm.target_type) {
    case 'building':
      return buildings.value.map((b) => ({ id: b.id, name: b.name }))
    case 'room':
      return rooms.value.map((r) => ({ id: r.id, name: roomLabel.value.get(r.id) ?? r.name }))
    case 'group':
      return groups.value.map((g) => ({ id: g.id, name: groupLabel.value.get(g.id) ?? g.name }))
  }
  return []
})
// "Whole school" is for school-wide assigners; "building" needs at least one visible building.
// Groups and users only for kinds that act on them (targetApplies): the modules' policies act on computers.
const targetTypes = computed(() =>
  TARGET_TYPES.filter(
    (tt) =>
      (tt !== 'org' || can('core.policies.assign')) &&
      (tt !== 'building' || buildings.value.length) &&
      targetApplies(policyOf(aForm.policy_id)?.kind, tt),
  ),
)
// Another policy chosen: a target type it can't take falls back to the first one it can.
watch(targetTypes, (types) => {
  if (types.length && !types.includes(aForm.target_type)) aForm.target_type = types[0]!
})
const searchDevices = (q: string, limit: number) => api.get<Page<Device>>('/devices', { q, limit })
const deviceLabel = (d: Device) => (d.display_name ? `${d.hostname} – ${d.display_name}` : d.hostname)
const searchUsers = (q: string, limit: number) => api.get<Page<User>>('/users', { q, limit })
const userLabel = (u: User) => (u.display_name && u.display_name !== u.username ? `${u.display_name} (${u.username})` : u.username)

async function loadTargets() {
  if (targetsLoaded) return
  // Each is optional depending on permissions.
  const opt = <T,>(p: Promise<T>, fallback: T) => p.catch(() => fallback)
  ;[rooms.value, groups.value, buildings.value] = await Promise.all([
    opt(api.get<Room[]>('/rooms'), []),
    canAnywhere('core.groups.read') ? opt(api.get<Group[]>('/groups'), []) : [],
    opt(api.get<Building[]>('/buildings'), []),
  ])
  targetsLoaded = true
}

/** Clear the target, or pick it when there is only one choice (e.g. a teacher with one room). */
function resetTarget() {
  const opts = targetOptions.value
  aForm.target_id = opts.length === 1 ? opts[0]!.id : ''
}
// Covers manual changes and the exam preset switching e.g. device -> room, which
// would otherwise keep a device id under target_type "room".
watch(() => aForm.target_type, resetTarget)

async function openAssign() {
  await loadTargets()
  Object.assign(aForm, {
    policy_id: assignable.value[0]?.id ?? '',
    target_type: can('core.policies.assign') ? 'org' : 'room',
    target_id: '',
    schedule_id: '',
    during_lessons: false,
    lesson_group_id: '',
    priority: 0,
    starts_at: '',
    ends_at: '',
    label: '',
  })
  resetTarget()
  examMode.value = false
  aError.value = ''
  assignOpen.value = true
}

/** Preset: high-priority override for a room that ends after `minutes`. */
function examPreset(minutes: number) {
  examMode.value = true
  if (policyOf(aForm.policy_id)?.kind !== 'dns') aForm.policy_id = dnsPolicies.value[0]!.id
  aForm.target_type = 'room'
  aForm.priority = 100
  aForm.label = t('policies.exam_label')
  aForm.starts_at = ''
  const end = new Date(serverNow() + minutes * 60_000)
  const pad = (n: number) => String(n).padStart(2, '0')
  aForm.ends_at = `${end.getFullYear()}-${pad(end.getMonth() + 1)}-${pad(end.getDate())}T${pad(end.getHours())}:${pad(end.getMinutes())}`
}

async function saveAssign() {
  try {
    await api.post('/policy-assignments', {
      policy_id: aForm.policy_id,
      target_type: aForm.target_type,
      target_id: aForm.target_type === 'org' ? null : aForm.target_id || null,
      schedule_id: aForm.schedule_id || null,
      during_lessons: aForm.during_lessons,
      lesson_group_id: (lessonGroupApplies.value && aForm.lesson_group_id) || null,
      priority: aForm.priority,
      starts_at: fromLocalInput(aForm.starts_at),
      ends_at: fromLocalInput(aForm.ends_at),
      label: aForm.label,
    })
    assignOpen.value = false
    saved()
    load()
  } catch (e) {
    aError.value = errorText(e)
  }
}
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./policies') }}</h1>
    <p>{{ t('policies.intro') }}</p>
  </div>

  <nav class="tabs">
    <RouterLink v-for="key in TABS" :key="key" :to="{ query: { tab: key } }" :class="{ active: tab === key }">
      {{ t(`policies.tab.${key}`) }}
    </RouterLink>
  </nav>

  <div v-if="error" class="alert err">{{ error }}</div>

  <!-- ------------------------------------------------------------ assignments -->
  <template v-if="tab === 'assignments'">
    <div class="toolbar" style="flex-wrap: wrap; gap: 8px">
      <div class="field"><input v-model="searchQuery" type="search" :aria-label="t('policies.filter_placeholder')" :placeholder="t('policies.filter_placeholder')" /></div>
      <span class="grow"></span>
      <span v-if="canAssign && !assignable.length" class="muted small">{{ t('policies.assign_needs_policy') }}</span>
      <button
        v-if="canAssign"
        :disabled="!assignable.length"
        :title="assignable.length ? '' : t('policies.assign_needs_policy')"
        @click="openAssign"
      >{{ t('policies.new_assignment') }}</button>
    </div>
    <div class="card table-wrap">
      <table class="stack">
        <thead>
          <tr>
            <th>{{ t('policies.policy') }}</th>
            <th>{{ t('policies.target') }}</th>
            <th>{{ t('policies.schedule') }}</th>
            <th>{{ t('policies.priority') }}</th>
            <th>{{ t('policies.period') }}</th>
            <th>{{ t('common.status') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="a in assignmentPage.rows" :key="a.id">
            <td :data-label="t('policies.policy')">
              <strong>{{ policyOf(a.policy_id)?.name ?? '?' }}</strong>
              <span class="badge" style="margin-left: 6px">{{ policyOf(a.policy_id)?.kind }}</span>
              <br v-if="a.label" /><span class="muted small">{{ a.label }}</span>
            </td>
            <td :data-label="t('policies.target')">
              {{ a.target_type === 'org' ? targetName(a) : `${targetTypeLabel(a.target_type)}: ${targetName(a)}` }}
              <span
                v-if="!targetApplies(policyOf(a.policy_id)?.kind, a.target_type)"
                class="badge warning"
                style="margin-left: 6px"
                :title="t('policies.target_not_applied_hint')"
              >{{ t('policies.target_not_applied') }}</span>
            </td>
            <td :data-label="t('policies.schedule')">{{ whenText(a) }}</td>
            <td :data-label="t('policies.priority')">{{ a.priority }}</td>
            <td class="small" :data-label="t('policies.period')"><span class="nowrap">{{ fmtDate(a.starts_at) }}</span> → <span class="nowrap">{{ fmtDate(a.ends_at) }}</span></td>
            <td :data-label="t('common.status')">
              <span v-if="isActiveNow(a)" class="badge ok">{{ t('policies.in_effect') }}</span>
              <span v-else class="badge closed">{{ t('policies.inactive') }}</span>
            </td>
            <td class="actions">
              <div v-if="canAssign && kindAllowed(policyOf(a.policy_id)?.kind ?? '')" class="actions">
                <button class="danger small" @click="delAssignment(a)">{{ t('common.delete') }}</button>
              </div>
            </td>
          </tr>
          <tr v-if="!assignmentPage.rows.length">
            <td colspan="7" class="empty">{{ t('policies.no_assignments') }}</td>
          </tr>
        </tbody>
      </table>
      <Pager v-model:offset="assignmentPage.offset" v-model:limit="assignmentPage.limit" :total="assignmentPage.total" />
    </div>
  </template>

  <!-- ------------------------------------------------------------ policies -->
  <template v-if="tab === 'policies'">
    <div v-if="!kinds.length" class="alert ok">{{ t('policies.no_kinds') }}</div>
    <div class="toolbar" style="flex-wrap: wrap; gap: 8px">
      <div class="field"><input v-model="searchQuery" type="search" :aria-label="t('policies.filter_placeholder')" :placeholder="t('policies.filter_placeholder')" /></div>
      <span class="grow"></span>
      <button v-if="canWrite" :disabled="!newKinds.length" @click="openPolicy(null)">{{ t('policies.new_policy') }}</button>
    </div>
    <div class="card table-wrap">
      <table class="stack">
        <thead>
          <tr>
            <th>{{ t('common.name') }}</th>
            <th>{{ t('common.type') }}</th>
            <th>{{ t('common.description') }}</th>
            <th>{{ t('policies.owner') }}</th>
            <th>{{ t('policies.modified') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in policyPage.rows" :key="p.id">
            <td :data-label="t('common.name')"><strong>{{ p.name }}</strong></td>
            <td :data-label="t('common.type')"><span class="badge">{{ p.kind }}</span></td>
            <td class="muted" :data-label="t('common.description')"><div class="clamp" :title="p.description">{{ p.description }}</div></td>
            <td class="small" :data-label="t('policies.owner')">{{ buildingName(p.building_id) }}</td>
            <td class="muted nowrap" :data-label="t('policies.modified')">{{ fmtDate(p.updated_at) }}</td>
            <td class="actions">
              <div v-if="kindAllowed(p.kind) && (canWrite || canEditOwner(p.building_id))" class="actions">
                <button v-if="canWrite" class="ghost small" @click="copyPolicy(p)">{{ t('common.copy') }}</button>
                <template v-if="canEditOwner(p.building_id)">
                  <button class="ghost small" @click="openPolicy(p)">{{ t('common.edit') }}</button>
                  <button class="danger small" @click="del(`/policies/${p.id}`, p.name)">{{ t('common.delete') }}</button>
                </template>
              </div>
            </td>
          </tr>
          <tr v-if="!policyPage.rows.length">
            <td colspan="6" class="empty">{{ t('policies.no_policies') }}</td>
          </tr>
        </tbody>
      </table>
      <Pager v-model:offset="policyPage.offset" v-model:limit="policyPage.limit" :total="policyPage.total" />
    </div>
  </template>

  <!-- ------------------------------------------------------------ schedules -->
  <template v-if="tab === 'schedules'">
    <div class="toolbar" style="flex-wrap: wrap; gap: 8px">
      <div class="field"><input v-model="searchQuery" type="search" :aria-label="t('policies.filter_placeholder')" :placeholder="t('policies.filter_placeholder')" /></div>
      <span class="grow"></span>
      <button v-if="canWrite" @click="openSchedule(null)">{{ t('policies.new_schedule') }}</button>
    </div>
    <div class="card table-wrap">
      <table class="stack">
        <thead>
          <tr>
            <th>{{ t('common.name') }}</th>
            <th>{{ t('policies.windows') }}</th>
            <th>{{ t('policies.timezone') }}</th>
            <th>{{ t('policies.owner') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in schedulePage.rows" :key="s.id">
            <td :data-label="t('common.name')"><strong>{{ s.name }}</strong></td>
            <td class="small" :data-label="t('policies.windows')"><div v-for="(w, i) in describeWindows(s.windows).split(' · ')" :key="i">{{ w }}</div></td>
            <td class="muted" :data-label="t('policies.timezone')">{{ s.timezone }}</td>
            <td class="small" :data-label="t('policies.owner')">{{ buildingName(s.building_id) }}</td>
            <td class="actions">
              <div v-if="canEditOwner(s.building_id)" class="actions">
                <button class="ghost small" @click="openSchedule(s)">{{ t('common.edit') }}</button>
                <button class="danger small" @click="del(`/schedules/${s.id}`, s.name)">{{ t('common.delete') }}</button>
              </div>
            </td>
          </tr>
          <tr v-if="!schedulePage.rows.length">
            <td colspan="5" class="empty">{{ t('policies.no_schedules') }}</td>
          </tr>
        </tbody>
      </table>
      <Pager v-model:offset="schedulePage.offset" v-model:limit="schedulePage.limit" :total="schedulePage.total" />
    </div>
  </template>

  <!-- ------------------------------------------------------------ dialogs -->
  <Modal v-if="policyDlg" :title="policyDlg.policy ? t('policies.edit_policy') : t('policies.new_policy_title')" wide @close="policyDlg = null">
    <form class="stack" @submit.prevent="savePolicy">
      <div v-if="pError" class="alert err">{{ pError }}</div>
      <div class="row">
        <div class="field">
          <label for="pol-f1">{{ t('policies.kind') }}</label>
          <select id="pol-f1" v-model="pForm.kind" :disabled="!!policyDlg.policy" @change="onKindChange(($event.target as HTMLSelectElement).value)">
            <option v-for="k in policyDlg.policy ? kinds : newKinds" :key="k.name" :value="k.name">{{ moduleTitle(k) }} ({{ k.name }})</option>
          </select>
          <span v-if="kindHelp" class="muted small">{{ kindHelp }}</span>
        </div>
        <div class="field">
          <label for="pol-f2">{{ t('common.name') }}</label>
          <input id="pol-f2" v-model="pForm.name" required maxlength="50" />
        </div>
      </div>
      <div class="field">
        <label for="pol-f3">{{ t('common.description') }}</label>
        <input id="pol-f3" v-model="pForm.description" />
      </div>
      <div class="field">
        <label for="pol-f4">{{ t('policies.owner') }}</label>
        <select id="pol-f4" v-model="pForm.building_id" :required="!orgWide">
          <option v-if="orgWide" value="">{{ t('policies.school_wide') }}</option>
          <option v-else value="" disabled>{{ t('policies.choose') }}</option>
          <option v-for="b in ownerBuildings" :key="b.id" :value="b.id">{{ b.name }}</option>
        </select>
        <span class="muted small">{{ !orgWide ? t('policies.owner_hint_manager') : ownPermission(pForm.kind) ? t('policies.owner_hint_org_own') : t('policies.owner_hint_org') }}</span>
      </div>
      <div class="stack" style="gap: 8px">
        <div class="row" style="justify-content: space-between; align-items: center">
          <label class="muted small">{{ pForm.mode === 'form' ? t('policies.data_form') : t('policies.data') }}</label>
          <button
            v-if="formPossible"
            type="button"
            class="ghost small"
            @click="setMode(pForm.mode === 'form' ? 'json' : 'form')"
          >
            {{ pForm.mode === 'form' ? t('policies.edit_json') : t('policies.edit_form') }}
          </button>
        </div>
        <RegistryItems v-if="pForm.mode === 'form' && isRegistry" v-model="pForm.fields" />
        <template v-else-if="pForm.mode === 'form' && kindSchema">
          <SchemaForm v-model="pForm.fields" :schema="kindSchema" :i18n-prefix="`policies.field.${pForm.kind}`" />
          <span v-if="formExtras.length" class="muted small">{{ t('policies.extra_keys', { keys: formExtras.join(', ') }) }}</span>
        </template>
        <textarea v-else v-model="pForm.data" class="mono" style="min-height: 180px"></textarea>
      </div>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="policyDlg = null">{{ t('common.cancel') }}</button>
        <button>{{ t('common.save') }}</button>
      </div>
    </form>
  </Modal>

  <Modal v-if="scheduleDlg" :title="scheduleDlg.schedule ? t('policies.edit_schedule') : t('policies.new_schedule_title')" wide @close="scheduleDlg = null">
    <form class="stack" @submit.prevent="saveSchedule">
      <div v-if="sError" class="alert err">{{ sError }}</div>
      <div class="row">
        <div class="field">
          <label for="pol-f5">{{ t('common.name') }}</label>
          <input id="pol-f5" v-model="sForm.name" required maxlength="50" :placeholder="t('policies.schedule_name_placeholder')" />
        </div>
        <div class="field">
          <label for="pol-f6">{{ t('policies.timezone') }}</label>
          <input id="pol-f6" v-model="sForm.timezone" required />
        </div>
      </div>
      <div class="field">
        <label for="pol-f7">{{ t('policies.owner') }}</label>
        <select id="pol-f7" v-model="sForm.building_id" :required="!orgWide">
          <option v-if="orgWide" value="">{{ t('policies.school_wide') }}</option>
          <option v-else value="" disabled>{{ t('policies.choose') }}</option>
          <option v-for="b in ownerBuildings" :key="b.id" :value="b.id">{{ b.name }}</option>
        </select>
        <span class="muted small">{{ orgWide ? t('policies.owner_hint_org') : t('policies.owner_hint_manager') }}</span>
      </div>
      <div class="field">
        <label>{{ t('policies.windows_label') }}</label>
        <div class="stack" style="gap: 8px">
          <div v-for="(w, i) in sForm.windows" :key="i" class="row window">
            <div class="chips">
              <label v-for="di in DAY_INDEXES" :key="di" class="check badge" :class="{ info: w.days.includes(di) }">
                <input type="checkbox" :checked="w.days.includes(di)" style="display: none" @change="toggleDay(w, di)" />{{ dayLabel(di) }}
              </label>
            </div>
            <DateTimeField v-model="w.start" type="time" required />
            <span>–</span>
            <DateTimeField v-model="w.end" type="time" required />
            <button type="button" class="ghost small" @click="sForm.windows.splice(i, 1)">✕</button>
          </div>
          <div>
            <button type="button" class="ghost small" @click="sForm.windows.push({ days: [0, 1, 2, 3, 4], start: '08:00', end: '08:45' })">
              {{ t('policies.add_window') }}
            </button>
          </div>
        </div>
      </div>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="scheduleDlg = null">{{ t('common.cancel') }}</button>
        <button>{{ t('common.save') }}</button>
      </div>
    </form>
  </Modal>

  <Modal v-if="assignOpen" :title="t('policies.new_assignment_title')" wide @close="assignOpen = false">
    <form class="stack" @submit.prevent="saveAssign">
      <div v-if="aError" class="alert err">{{ aError }}</div>
      <div v-if="dnsPolicies.length" class="row">
        <span class="muted small">{{ t('policies.quick') }}</span>
        <button type="button" class="ghost small" @click="examPreset(45)">{{ t('policies.exam', { minutes: 45 }) }}</button>
        <button type="button" class="ghost small" @click="examPreset(90)">{{ t('policies.exam', { minutes: 90 }) }}</button>
      </div>
      <div class="field">
        <label for="pol-f8">{{ t('policies.policy') }}</label>
        <select id="pol-f8" v-model="aForm.policy_id" required>
          <option v-for="p in examMode ? dnsPolicies : assignable" :key="p.id" :value="p.id">{{ p.name }} ({{ p.kind }})</option>
        </select>
      </div>
      <div class="row">
        <div class="field">
          <label for="pol-f9">{{ t('policies.target_type') }}</label>
          <select id="pol-f9" v-model="aForm.target_type">
            <option v-for="tt in targetTypes" :key="tt" :value="tt">{{ targetTypeLabel(tt) }}</option>
          </select>
        </div>
        <div v-if="aForm.target_type !== 'org'" class="field">
          <label>{{ t('policies.target') }}</label>
          <RemotePicker
            v-if="aForm.target_type === 'device'"
            :key="'device'"
            v-model="aForm.target_id"
            :search="searchDevices"
            :label="deviceLabel"
            required
          />
          <RemotePicker
            v-else-if="aForm.target_type === 'user'"
            :key="'user'"
            v-model="aForm.target_id"
            :search="searchUsers"
            :label="userLabel"
            required
          />
          <select v-else v-model="aForm.target_id" required>
            <option value="" disabled>{{ t('policies.choose') }}</option>
            <option v-for="o in targetOptions" :key="o.id" :value="o.id">{{ o.name }}</option>
          </select>
        </div>
      </div>
      <div class="row">
        <div class="field">
          <label for="pol-f10">{{ t('policies.schedule_optional') }}</label>
          <select id="pol-f10" v-model="aForm.schedule_id">
            <option value="">{{ t('policies.always') }}</option>
            <option v-for="s in schedules" :key="s.id" :value="s.id">{{ s.name }}</option>
          </select>
        </div>
        <div class="field">
          <label for="pol-f11">{{ t('policies.priority') }}</label>
          <input id="pol-f11" v-model.number="aForm.priority" type="number" min="-1000" max="1000" />
          <span v-if="assignHelp" class="muted small">{{ assignHelp }}</span>
        </div>
      </div>
      <div v-if="hasModule('timetable')" class="field">
        <label class="check"><input id="pol-f15" v-model="aForm.during_lessons" type="checkbox" /> {{ t('policies.only_during_lessons') }}</label>
        <span class="muted small">{{ t('policies.only_during_lessons.help') }}</span>
        <select v-if="lessonGroupApplies" id="pol-f16" v-model="aForm.lesson_group_id" :aria-label="t('policies.lessons_of')">
          <option value="">{{ t('policies.any_class') }}</option>
          <option v-for="g in groups" :key="g.id" :value="g.id">{{ groupLabel.get(g.id) ?? g.name }}</option>
        </select>
      </div>
      <div class="row">
        <div class="field">
          <label for="pol-f12">{{ t('policies.starts') }}</label>
          <DateTimeField id="pol-f12" v-model="aForm.starts_at" type="datetime-local" />
        </div>
        <div class="field">
          <label for="pol-f13">{{ t('policies.ends') }}</label>
          <DateTimeField id="pol-f13" v-model="aForm.ends_at" type="datetime-local" />
        </div>
      </div>
      <div class="field">
        <label for="pol-f14">{{ t('policies.label') }}</label>
        <input id="pol-f14" v-model="aForm.label" :placeholder="t('policies.label_placeholder')" />
      </div>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="assignOpen = false">{{ t('common.cancel') }}</button>
        <button>{{ t('common.save') }}</button>
      </div>
    </form>
  </Modal>
</template>

<style scoped>
.window {
  align-items: center;
}
.window input[type='time'] {
  width: 135px;
}
.window > button {
  width: auto; /* not the full-width phone button of .row > button */
}
/* a phone: each time window is its own box, the times share the row with the remove button */
@media (width <= 600px) {
  .window {
    padding: 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  .window input[type='time'] {
    flex: 1 1 100px;
    width: auto;
    min-width: 0;
  }
}
</style>
