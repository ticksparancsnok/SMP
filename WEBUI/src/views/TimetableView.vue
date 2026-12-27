<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// The lessons of one class, room or teacher in one week, as they are held: the server applies the A/B weeks, the days
// without school and the changes of single days. A click on a lesson changes it on that day only, or every week.
import { computed, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { api, errorText } from '../api/client'
import type { BellPeriod, BellsSaved, Building, DayOff, Group, HeldLesson, LessonSaved, Page, Room, TimetableWeek, User } from '../api/types'
import DateTimeField from '../components/DateTimeField.vue'
import Modal from '../components/Modal.vue'
import RemotePicker from '../components/RemotePicker.vue'
import { DAY_INDEXES, dayLabel, fmtClock, groupLabels, roomLabels, TEACHING_ROLES } from '../format'
import { intlLocale, t } from '../i18n'
import { saved, undoable } from '../notify'
import { serverNow } from '../serverClock'
import { can, canAnywhere, session } from '../session'

const route = useRoute()
const TABS = ['week', 'calendar'] as const
const tab = computed(() => (route.query.tab === 'calendar' ? 'calendar' : 'week'))

const canWrite = computed(() => canAnywhere('timetable.lessons.write'))
const canManageCalendar = computed(() => can('timetable.calendar.manage'))
const error = ref('')

// ---------------------------------------------------------------- dates (local "YYYY-MM-DD", no time zones involved)
const pad = (n: number) => String(n).padStart(2, '0')
const iso = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
const parse = (day: string) => new Date(`${day}T12:00:00`)
function addDays(day: string, days: number): string {
  const d = parse(day)
  d.setDate(d.getDate() + days)
  return iso(d)
}
const today = () => iso(new Date(serverNow()))
const weekdayOf = (day: string) => (parse(day).getDay() + 6) % 7 // 0 = Monday
const mondayOf = (day: string) => addDays(day, -weekdayOf(day))
const shortDate = (day: string) => parse(day).toLocaleDateString(intlLocale(), { month: 'short', day: 'numeric' })
const longDate = (day: string) =>
  parse(day).toLocaleDateString(intlLocale(), { year: 'numeric', month: 'long', day: 'numeric', weekday: 'long' })

// ---------------------------------------------------------------- whose timetable
type By = 'group' | 'room' | 'teacher'
const groups = shallowRef<Group[]>([])
const rooms = shallowRef<Room[]>([])
const buildings = shallowRef<Building[]>([])
const groupLabel = computed(() => groupLabels(groups.value, buildings.value))
const roomLabel = computed(() => roomLabels(rooms.value))
/** Classes first: they are what a timetable is mostly about, but any group can have lessons (a study circle). */
const sortedGroups = computed(() =>
  [...groups.value].sort(
    (a, b) => Number(b.kind === 'class') - Number(a.kind === 'class') || a.name.localeCompare(b.name, undefined, { numeric: true }),
  ),
)

const by = ref<By>('group')
const chosen = reactive<Record<By, string>>({ group: '', room: '', teacher: '' })
const teaches = computed(() => (session.me?.roles ?? []).some((r) => (TEACHING_ROLES as readonly string[]).includes(r.role ?? '')))
const canListUsers = computed(() => canAnywhere('core.users.read'))
const me = computed(() => (session.me ? ({ id: session.me.id, username: session.me.username ?? '', display_name: session.me.display_name ?? '' } as User) : null))
const searchTeachers = (q: string, limit: number) => api.get<Page<User>>('/users', { role: [...TEACHING_ROLES], q, limit })
const userLabel = (u: User) => u.display_name || u.username

// ---------------------------------------------------------------- the week
/** The whole week, or only the day picked; this browser remembers which. */
type View = 'week' | 'day'
const VIEW_KEY = 'smp.timetable.view'
function storedView(): View {
  try {
    return localStorage.getItem(VIEW_KEY) === 'day' ? 'day' : 'week'
  } catch {
    return 'week' // storage blocked
  }
}
const view = ref<View>(storedView())
watch(view, (v) => {
  try {
    localStorage.setItem(VIEW_KEY, v)
  } catch {
    // storage blocked: the choice lasts until the page is closed
  }
})

const day = ref(today())
const step = (by: 1 | -1) => (day.value = addDays(day.value, view.value === 'day' ? by : by * 7))
function openDay(d: string) {
  day.value = d
  view.value = 'day'
}
const week = shallowRef<TimetableWeek | null>(null)
const removing = new Set<string>() // deletes that wait for their Undo: a reload meanwhile doesn't bring them back
const loading = ref(false)

let seq = 0
async function loadWeek() {
  const mine = ++seq
  const id = chosen[by.value]
  if (!id) {
    week.value = null
    return
  }
  loading.value = true
  try {
    const found = await api.get<TimetableWeek>('/timetable/week', { day: day.value, [`${by.value}_id`]: id })
    if (mine !== seq) return
    week.value = { ...found, entries: found.entries.filter((e) => !removing.has(e.lesson.id)) }
    error.value = ''
  } catch (e) {
    if (mine === seq) error.value = errorText(e)
  } finally {
    if (mine === seq) loading.value = false
  }
}
watch([by, () => chosen[by.value], () => mondayOf(day.value)], loadWeek)

/** The day picked; or Monday to Friday, and the weekend days that have something on them. */
const columns = computed(() =>
  (week.value?.days ?? [])
    .map((d) => ({ ...d, entries: (week.value?.entries ?? []).filter((e) => e.day === d.day) }))
    .filter((d, i) => (view.value === 'day' ? d.day === day.value : i < 5 || d.entries.length)),
)
const title = computed(() => {
  if (view.value === 'day') return longDate(day.value)
  const monday = mondayOf(day.value)
  return `${shortDate(monday)} – ${shortDate(addDays(monday, 6))}`
})
const pickDay = (v: string) => {
  if (v) day.value = v
}
/** Is the lesson, as held that day, not in the room (or with the teacher) whose timetable is shown? */
const movedAway = (e: HeldLesson) =>
  (by.value === 'room' && e.room_id !== chosen.room) || (by.value === 'teacher' && e.teacher_id !== chosen.teacher)

const loaded = ref(false) // until then nobody knows that there is no class
onMounted(async () => {
  const opt = <T,>(p: Promise<T>, fallback: T) => p.catch(() => fallback)
  ;[groups.value, rooms.value, buildings.value] = await Promise.all([
    canAnywhere('core.groups.read') ? opt(api.get<Group[]>('/groups'), []) : [],
    opt(api.get<Room[]>('/rooms'), []),
    opt(api.get<Building[]>('/buildings'), []),
  ])
  chosen.group = sortedGroups.value[0]?.id ?? ''
  chosen.room = rooms.value[0]?.id ?? ''
  if (teaches.value) chosen.teacher = session.me?.id ?? ''
  // Who only teaches starts with their own lessons; who makes the timetable with the first class.
  if (chosen.teacher && !canWrite.value) by.value = 'teacher'
  loaded.value = true
  await Promise.all([loadDaysOff(), loadBells()]) // the week loads by itself: the watch above sees whose timetable was chosen
})

// ---------------------------------------------------------------- the bell plan
/** The school's periods, in order. None: no plan, lessons have any times. Otherwise the server takes only lessons that
 * start and end with a period. */
const bells = shallowRef<BellPeriod[]>([])
const bellForm = ref<BellPeriod[]>([])
const bellsEdited = computed(() => JSON.stringify(bellForm.value) !== JSON.stringify(bells.value))
const bellError = ref('')
const savingBells = ref(false)
/** What the plan would do to the lessons, to be confirmed (or, with lessons outside every period, only told). */
const bellCheck = shallowRef<BellsSaved | null>(null)
const resetBells = () => (bellForm.value = bells.value.map((b) => ({ ...b })))
async function loadBells() {
  try {
    bells.value = await api.get<BellPeriod[]>('/timetable/bells')
    resetBells()
  } catch (e) {
    error.value = errorText(e)
  }
}
const minutes = (clock: string) => Number(clock.slice(0, 2)) * 60 + Number(clock.slice(3))
const clock = (m: number) => `${pad(Math.floor(m / 60))}:${pad(m % 60)}`
/** The next period: as long as the last one, after the same break. */
function addBell() {
  const [before, last] = bellForm.value.slice(-2).length === 2 ? bellForm.value.slice(-2) : [undefined, bellForm.value[0]]
  if (!last) {
    bellForm.value.push({ number: 1, start_time: '08:00', end_time: '08:45' })
    return
  }
  const pause = before ? Math.max(0, minutes(last.start_time) - minutes(before.end_time)) : 10
  const start = minutes(last.end_time) + pause
  const end = start + minutes(last.end_time) - minutes(last.start_time)
  const late = !last.start_time || !last.end_time || end >= 24 * 60 // no room left in the day, or a time is missing: to be filled in
  bellForm.value.push({ number: last.number + 1, start_time: late ? '' : clock(start), end_time: late ? '' : clock(end) })
}
async function saveBells(confirmed: boolean) {
  savingBells.value = true
  bellError.value = ''
  try {
    const put = (dry_run: boolean) => api.put<BellsSaved>('/timetable/bells', { bells: bellForm.value, dry_run })
    if (!confirmed) {
      const check = await put(true)
      if (check.moved.length || check.unplaced.length) {
        bellCheck.value = check
        return
      }
    }
    await put(false)
    bellCheck.value = null
    await Promise.all([loadBells(), loadWeek()])
  } catch (e) {
    bellCheck.value = null
    bellError.value = errorText(e)
  } finally {
    savingBells.value = false
  }
}
/** "3." or "3–4.": the periods of a lesson. */
function periods(x: { start_time: string; end_time: string }): string {
  const first = bells.value.find((b) => b.start_time === x.start_time)
  const last = bells.value.find((b) => b.end_time === x.end_time)
  if (!first || !last) return ''
  return first === last ? `${first.number}.` : `${first.number}–${last.number}.`
}
const lessonText = (x: HeldLesson['lesson']) => `${x.group_name}, ${x.subject}, ${dayLabel(x.weekday)} ${fmtClock(x.start_time)}–${fmtClock(x.end_time)}`

// ---------------------------------------------------------------- the lesson dialog
/** null entry: a new lesson. scope: what "Save" changes, the lesson of that day or the weekly one. */
const dlg = ref<{ entry: HeldLesson | null } | null>(null)
const scope = ref<'day' | 'weekly'>('weekly')
const formError = ref('')
const saving = ref(false)
const overlaps = ref<string[]>([])
const form = reactive({
  group_id: '', subject: '', teacher_id: '', room_id: '', weekday: 0, week: 'every', start_time: '08:00', end_time: '08:45',
})
const dayForm = reactive({ cancelled: false, room_id: '', teacher_id: '', note: '' })
const asUser = (id: string | null | undefined, name: string | null | undefined) =>
  id ? ({ id, username: name ?? '?', display_name: name ?? '?' } as User) : null
const weeklyTeacher = computed(() => asUser(dlg.value?.entry?.lesson.teacher_id, dlg.value?.entry?.lesson.teacher_name) ?? me.value)
const dayTeacher = computed(() => asUser(dlg.value?.entry?.teacher_id, dlg.value?.entry?.teacher_name))

function openNew() {
  Object.assign(form, {
    group_id: chosen.group && by.value === 'group' ? chosen.group : '',
    subject: '',
    teacher_id: by.value === 'teacher' && chosen.teacher === session.me?.id ? chosen.teacher : '',
    room_id: by.value === 'room' ? chosen.room : '',
    weekday: view.value === 'day' ? weekdayOf(day.value) : Math.min(weekdayOf(day.value), 4),
    week: 'every',
    start_time: form.start_time,
    end_time: form.end_time,
  })
  if (bells.value.length && !periods(form)) {
    form.start_time = bells.value[0]!.start_time
    form.end_time = bells.value[0]!.end_time
  }
  scope.value = 'weekly'
  formError.value = ''
  dlg.value = { entry: null }
}

function openEntry(e: HeldLesson) {
  const x = e.lesson
  Object.assign(form, {
    group_id: x.group_id, subject: x.subject, teacher_id: x.teacher_id ?? '', room_id: x.room_id ?? '',
    weekday: x.weekday, week: x.week, start_time: x.start_time, end_time: x.end_time,
  })
  Object.assign(dayForm, {
    cancelled: e.cancelled,
    room_id: e.room_id !== x.room_id ? (e.room_id ?? '') : '',
    teacher_id: e.teacher_id !== x.teacher_id ? (e.teacher_id ?? '') : '',
    note: e.note,
  })
  scope.value = 'day'
  formError.value = ''
  dlg.value = { entry: e }
}

/** Another first period: the lesson is that one period, until a later last one is chosen. */
function startPicked() {
  form.end_time = bells.value.find((b) => b.start_time === form.start_time)?.end_time ?? form.end_time
}

/** Run one change of the dialog, then close it and show the week again. */
async function act(what: () => Promise<unknown>) {
  saving.value = true
  try {
    await what()
    dlg.value = null
    saved()
    await loadWeek()
  } catch (e) {
    formError.value = errorText(e)
  } finally {
    saving.value = false
  }
}

const changePath = (e: HeldLesson) => `/timetable/lessons/${e.lesson.id}/changes/${e.day}`

function save() {
  const entry = dlg.value!.entry
  overlaps.value = []
  if (entry && scope.value === 'day') {
    const body = {
      cancelled: dayForm.cancelled, room_id: dayForm.room_id || null, teacher_id: dayForm.teacher_id || null, note: dayForm.note.trim(),
    }
    const same = !body.cancelled && !body.room_id && !body.teacher_id && !body.note
    if (same && !entry.changed) {
      dlg.value = null
      return
    }
    return act(() => (same ? api.del(changePath(entry)) : api.put(changePath(entry), body)))
  }
  return act(async () => {
    const body = { ...form, teacher_id: form.teacher_id || null, room_id: form.room_id || null }
    const result = entry
      ? await api.put<LessonSaved>(`/timetable/lessons/${entry.lesson.id}`, body)
      : await api.post<LessonSaved>('/timetable/lessons', body)
    overlaps.value = result.overlaps.map((o) =>
      t('timetable.overlap', {
        same: o.same.map((s) => t(`timetable.same.${s}`)).join(', '),
        group: o.lesson.group_name, subject: o.lesson.subject, time: `${fmtClock(o.lesson.start_time)}–${fmtClock(o.lesson.end_time)}`,
      }),
    )
  })
}

function removeLesson() {
  const entry = dlg.value!.entry!
  undoable(t('common.removed', { what: entry.lesson.subject }), {
    hide() {
      dlg.value = null
      removing.add(entry.lesson.id)
      if (week.value) week.value = { ...week.value, entries: week.value.entries.filter((e) => e.lesson.id !== entry.lesson.id) }
    },
    restore() {
      removing.delete(entry.lesson.id)
      void loadWeek()
    },
    async commit() {
      await api.del(`/timetable/lessons/${entry.lesson.id}`)
      await loadWeek()
    },
  })
}

// ---------------------------------------------------------------- days without school, A/B weeks
const daysOff = shallowRef<DayOff[]>([])
const offForm = reactive({ name: '', first_day: '', last_day: '' })
async function loadDaysOff() {
  try {
    const all = await api.get<DayOff[]>('/timetable/days-off')
    daysOff.value = all.filter((x) => !removing.has(x.id))
  } catch (e) {
    error.value = errorText(e)
  }
}
async function changeCalendar(what: () => Promise<unknown>) {
  try {
    await what()
    error.value = ''
    await Promise.all([loadDaysOff(), loadWeek()])
  } catch (e) {
    error.value = errorText(e)
  }
}
const addDayOff = () =>
  changeCalendar(async () => {
    await api.post('/timetable/days-off', { ...offForm, last_day: offForm.last_day || offForm.first_day })
    Object.assign(offForm, { name: '', first_day: '', last_day: '' })
  })
function removeDayOff(d: DayOff) {
  undoable(t('common.removed', { what: d.name }), {
    hide() {
      removing.add(d.id)
      daysOff.value = daysOff.value.filter((x) => x.id !== d.id)
    },
    restore() {
      removing.delete(d.id)
      void loadDaysOff()
    },
    async commit() {
      await api.del(`/timetable/days-off/${d.id}`)
      await Promise.all([loadDaysOff(), loadWeek()])
    },
  })
}

// The letter of this week needs no class or room: asked from the server, which knows the school's setting.
const thisWeek = ref('')
async function loadLetter() {
  const id = session.me?.id
  if (!id) return
  thisWeek.value = (await api.get<TimetableWeek>('/timetable/week', { day: today(), teacher_id: id }).catch(() => null))?.letter ?? ''
}
watch(tab, (v) => v === 'calendar' && loadLetter(), { immediate: true })
const swapWeeks = () => {
  const monday = mondayOf(today())
  // Any day of an A week: next week's Monday when this one is to be a B week.
  const a_week = thisWeek.value === 'A' ? addDays(monday, 7) : monday
  return changeCalendar(async () => {
    await api.put('/modules/timetable/settings', { a_week })
    await loadLetter()
  })
}
</script>

<template>
  <div class="page-head spread">
    <div>
      <h1>{{ t('nav./timetable') }}</h1>
      <p>{{ t('timetable.subtitle') }}</p>
    </div>
    <button v-if="canWrite && tab === 'week'" @click="openNew">{{ t('timetable.new') }}</button>
  </div>
  <nav class="tabs">
    <RouterLink v-for="key in TABS" :key="key" :to="{ query: { tab: key } }" :class="{ active: tab === key }">
      {{ t(`timetable.tab.${key}`) }}
    </RouterLink>
  </nav>
  <div v-if="error" class="alert err">{{ error }}</div>

  <template v-if="tab === 'week'">
    <div v-if="overlaps.length" class="alert warn" role="status">
      <strong>{{ t('timetable.overlaps') }}</strong>
      <div v-for="o in overlaps" :key="o">{{ o }}</div>
    </div>
    <div class="toolbar">
      <div class="field">
        <label for="tt-by">{{ t('timetable.show') }}</label>
        <select id="tt-by" v-model="by">
          <option value="group">{{ t('timetable.by.group') }}</option>
          <option value="room">{{ t('timetable.by.room') }}</option>
          <option v-if="teaches || canListUsers" value="teacher">{{ t('timetable.by.teacher') }}</option>
        </select>
      </div>
      <div class="field">
        <label for="tt-who">{{ t(`timetable.by.${by}`) }}</label>
        <select v-if="by === 'group'" id="tt-who" v-model="chosen.group">
          <option v-for="g in sortedGroups" :key="g.id" :value="g.id">{{ groupLabel.get(g.id) ?? g.name }}</option>
        </select>
        <select v-else-if="by === 'room'" id="tt-who" v-model="chosen.room">
          <option v-for="r in rooms" :key="r.id" :value="r.id">{{ roomLabel.get(r.id) ?? r.name }}</option>
        </select>
        <RemotePicker
          v-else-if="canListUsers"
          v-model="chosen.teacher"
          :search="searchTeachers"
          :label="userLabel"
          :initial="teaches ? me : null"
        />
        <input v-else id="tt-who" :value="me ? userLabel(me) : ''" disabled />
      </div>
      <div class="grow"></div>
      <div class="weeks">
        <select v-model="view" :aria-label="t('timetable.view')">
          <option value="week">{{ t('timetable.view.week') }}</option>
          <option value="day">{{ t('timetable.view.day') }}</option>
        </select>
        <button class="ghost" :aria-label="t(`timetable.previous_${view}`)" :title="t(`timetable.previous_${view}`)" @click="step(-1)">‹</button>
        <button class="ghost" @click="day = today()">{{ t(`timetable.this_${view}`) }}</button>
        <button class="ghost" :aria-label="t(`timetable.next_${view}`)" :title="t(`timetable.next_${view}`)" @click="step(1)">›</button>
        <DateTimeField type="date" :model-value="day" :aria-label="t('timetable.go_to_date')" @update:model-value="pickDay" />
      </div>
    </div>

    <div v-if="!chosen[by] && loaded" class="card empty">{{ t(`timetable.nothing.${by}`) }}</div>
    <template v-else-if="chosen[by] && week">
      <p class="week-title">
        <strong>{{ title }}</strong> <span class="badge">{{ t('timetable.week_letter', { letter: week.letter }) }}</span>
      </p>
      <div class="week" :class="{ loading }" :style="{ '--days': columns.length }">
        <section v-for="c in columns" :key="c.day" class="day" :class="{ today: c.day === today(), off: c.off }">
          <h2 v-if="view === 'week'">
            <button class="day-link" :title="t('timetable.open_day')" @click="openDay(c.day)">
              {{ dayLabel(weekdayOf(c.day)) }} <span class="muted small">{{ shortDate(c.day) }}</span>
            </button>
          </h2>
          <p v-if="c.off" class="muted">{{ t('timetable.no_school', { name: c.off }) }}</p>
          <p v-else-if="!c.entries.length" class="muted small">{{ t('timetable.no_lessons') }}</p>
          <component
            :is="e.lesson.can_write ? 'button' : 'div'"
            v-for="e in c.entries"
            :key="e.lesson.id"
            class="lesson"
            :class="{ cancelled: e.cancelled || movedAway(e) }"
            :type="e.lesson.can_write ? 'button' : undefined"
            @click="e.lesson.can_write && openEntry(e)"
          >
            <span class="time"><strong v-if="periods(e.lesson)">{{ periods(e.lesson) }}</strong> {{ fmtClock(e.lesson.start_time) }}–{{ fmtClock(e.lesson.end_time) }}</span>
            <strong class="subject">{{ e.lesson.subject }}</strong>
            <span v-if="by !== 'group'">{{ e.lesson.group_name }}</span>
            <span v-if="by !== 'room' || movedAway(e)">{{ e.room_name ?? t('timetable.no_room') }}</span>
            <span v-if="by !== 'teacher' || movedAway(e)">{{ e.teacher_name ?? t('timetable.no_teacher') }}</span>
            <span v-if="e.cancelled" class="badge closed">{{ t('timetable.cancelled') }}</span>
            <span v-else-if="movedAway(e)" class="badge warning">{{ t(`timetable.moved.${by}`) }}</span>
            <span v-else-if="e.changed" class="badge warning">{{ t('timetable.changed') }}</span>
            <span v-if="e.lesson.week !== 'every'" class="badge">{{ t('timetable.week_letter', { letter: e.lesson.week }) }}</span>
            <em v-if="e.note" class="small">{{ e.note }}</em>
          </component>
        </section>
      </div>
    </template>
  </template>

  <template v-else>
    <div class="card table-wrap">
      <h2>{{ t('timetable.bells') }}</h2>
      <p class="muted">{{ t('timetable.bells_help') }}</p>
      <div v-if="bellError" class="alert err">{{ bellError }}</div>
      <form @submit.prevent="saveBells(false)">
        <table v-if="bellForm.length" class="bells">
          <thead>
            <tr>
              <th>{{ t('timetable.period') }}</th>
              <th>{{ t('timetable.start') }}</th>
              <th>{{ t('timetable.end') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(b, i) in bellForm" :key="i">
              <template v-if="canManageCalendar">
                <td><input v-model.number="b.number" type="number" min="0" max="20" required :aria-label="t('timetable.period')" /></td>
                <td><DateTimeField v-model="b.start_time" type="time" required :aria-label="t('timetable.start')" /></td>
                <td><DateTimeField v-model="b.end_time" type="time" required :aria-label="t('timetable.end')" /></td>
                <td class="actions">
                  <button type="button" class="ghost small" :aria-label="t('timetable.remove_period', { n: b.number })"
                          :title="t('timetable.remove_period', { n: b.number })" @click="bellForm.splice(i, 1)">✕</button>
                </td>
              </template>
              <template v-else>
                <td><strong>{{ b.number }}.</strong></td>
                <td>{{ fmtClock(b.start_time) }}</td>
                <td>{{ fmtClock(b.end_time) }}</td>
                <td></td>
              </template>
            </tr>
          </tbody>
        </table>
        <p v-else>{{ t('timetable.no_bells') }}</p>
        <div v-if="canManageCalendar" class="bell-buttons">
          <button v-if="bellForm.length <= 20" type="button" class="ghost" @click="addBell">{{ t('timetable.add_period') }}</button>
          <template v-if="bellsEdited">
            <button type="button" class="ghost" @click="resetBells">{{ t('common.cancel') }}</button>
            <button :disabled="savingBells">{{ t('common.save') }}</button>
          </template>
        </div>
      </form>
    </div>
    <div class="card">
      <h2>{{ t('timetable.ab_title') }}</h2>
      <p class="muted">{{ t('timetable.ab_help') }}</p>
      <div v-if="thisWeek" class="row">
        <span>{{ t('timetable.this_week_is', { letter: thisWeek }) }}</span>
        <button v-if="canManageCalendar" class="ghost small" @click="swapWeeks">
          {{ t('timetable.make_this_week', { letter: thisWeek === 'A' ? 'B' : 'A' }) }}
        </button>
      </div>
    </div>
    <div class="card table-wrap">
      <h2>{{ t('timetable.days_off') }}</h2>
      <p class="muted">{{ t('timetable.days_off_help') }}</p>
      <form v-if="canManageCalendar" class="toolbar" @submit.prevent="addDayOff">
        <div class="field">
          <label for="tt-o1">{{ t('common.name') }}</label>
          <input id="tt-o1" v-model="offForm.name" required maxlength="200" :placeholder="t('timetable.day_off_placeholder')" />
        </div>
        <div class="field">
          <label for="tt-o2">{{ t('timetable.first_day') }}</label>
          <DateTimeField id="tt-o2" v-model="offForm.first_day" type="date" required />
        </div>
        <div class="field">
          <label for="tt-o3">{{ t('timetable.last_day') }}</label>
          <DateTimeField id="tt-o3" v-model="offForm.last_day" type="date" :min="offForm.first_day" />
        </div>
        <button>{{ t('timetable.add') }}</button>
      </form>
      <table class="stack">
        <thead>
          <tr>
            <th>{{ t('common.name') }}</th>
            <th>{{ t('timetable.first_day') }}</th>
            <th>{{ t('timetable.last_day') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="d in daysOff" :key="d.id">
            <td :data-label="t('common.name')"><strong>{{ d.name }}</strong></td>
            <td :data-label="t('timetable.first_day')">{{ longDate(d.first_day) }}</td>
            <td :data-label="t('timetable.last_day')">{{ longDate(d.last_day) }}</td>
            <td class="actions">
              <button v-if="canManageCalendar" class="danger small" @click="removeDayOff(d)">{{ t('common.delete') }}</button>
            </td>
          </tr>
          <tr v-if="!daysOff.length">
            <td colspan="4" class="empty">{{ t('timetable.no_days_off') }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </template>

  <Modal v-if="bellCheck" :title="t('timetable.bells')" @close="bellCheck = null">
    <template v-if="bellCheck.unplaced.length">
      <div class="alert err">{{ t('timetable.bells_unplaced') }}</div>
      <ul class="lessons">
        <li v-for="x in bellCheck.unplaced" :key="x.id">{{ lessonText(x) }}</li>
      </ul>
      <div class="modal-foot">
        <button type="button" @click="bellCheck = null">{{ t('common.close') }}</button>
      </div>
    </template>
    <template v-else>
      <p>{{ t('timetable.bells_move') }}</p>
      <ul class="lessons">
        <li v-for="m in bellCheck.moved" :key="m.lesson.id">{{ lessonText(m.lesson) }} → <strong>{{ fmtClock(m.start_time) }}–{{ fmtClock(m.end_time) }}</strong></li>
      </ul>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="bellCheck = null">{{ t('common.cancel') }}</button>
        <button type="button" :disabled="savingBells" @click="saveBells(true)">{{ t('common.save') }}</button>
      </div>
    </template>
  </Modal>

  <Modal v-if="dlg" :title="dlg.entry ? `${dlg.entry.lesson.group_name}: ${dlg.entry.lesson.subject}` : t('timetable.new_title')" @close="dlg = null">
    <form class="stack" @submit.prevent="save">
      <div v-if="formError" class="alert err">{{ formError }}</div>
      <fieldset v-if="dlg.entry" class="scope">
        <legend>{{ t('timetable.change_what') }}</legend>
        <label class="check"><input v-model="scope" type="radio" value="day" /> {{ t('timetable.only_on', { date: longDate(dlg.entry.day) }) }}</label>
        <label class="check"><input v-model="scope" type="radio" value="weekly" /> {{ t('timetable.every_week') }}</label>
      </fieldset>

      <template v-if="dlg.entry && scope === 'day'">
        <label class="check"><input id="tt-c1" v-model="dayForm.cancelled" type="checkbox" /> {{ t('timetable.is_cancelled') }}</label>
        <template v-if="!dayForm.cancelled">
          <div class="field">
            <label for="tt-c2">{{ t('common.room') }}</label>
            <select id="tt-c2" v-model="dayForm.room_id">
              <option value="">{{ t('timetable.usual', { name: dlg.entry.lesson.room_name ?? '–' }) }}</option>
              <option v-for="r in rooms" :key="r.id" :value="r.id">{{ roomLabel.get(r.id) ?? r.name }}</option>
            </select>
          </div>
          <div class="field">
            <label>{{ t('timetable.substitute') }}</label>
            <span class="muted small">{{ t('timetable.usual', { name: dlg.entry.lesson.teacher_name ?? '–' }) }}</span>
            <RemotePicker v-model="dayForm.teacher_id" :search="searchTeachers" :label="userLabel" :initial="dayTeacher" />
            <button v-if="dayForm.teacher_id" type="button" class="ghost small" @click="dayForm.teacher_id = ''">{{ t('timetable.no_substitute') }}</button>
          </div>
        </template>
        <div class="field">
          <label for="tt-c3">{{ t('timetable.note') }}</label>
          <input id="tt-c3" v-model="dayForm.note" maxlength="200" />
        </div>
      </template>

      <template v-else>
        <div class="row">
          <div class="field">
            <label for="tt-f1">{{ t('timetable.by.group') }}</label>
            <select id="tt-f1" v-model="form.group_id" required>
              <option value="" disabled>{{ t('policies.choose') }}</option>
              <option v-for="g in sortedGroups" :key="g.id" :value="g.id">{{ groupLabel.get(g.id) ?? g.name }}</option>
            </select>
          </div>
          <div class="field">
            <label for="tt-f2">{{ t('timetable.subject') }}</label>
            <input id="tt-f2" v-model="form.subject" required maxlength="200" />
          </div>
        </div>
        <div class="row">
          <div class="field">
            <label for="tt-f3">{{ t('timetable.day') }}</label>
            <select id="tt-f3" v-model.number="form.weekday">
              <option v-for="d in DAY_INDEXES" :key="d" :value="d">{{ dayLabel(d) }}</option>
            </select>
          </div>
          <div class="field">
            <label for="tt-f4">{{ t('timetable.weeks') }}</label>
            <select id="tt-f4" v-model="form.week">
              <option value="every">{{ t('timetable.weeks.every') }}</option>
              <option value="A">{{ t('timetable.weeks.A') }}</option>
              <option value="B">{{ t('timetable.weeks.B') }}</option>
            </select>
          </div>
        </div>
        <div v-if="bells.length" class="row">
          <div class="field">
            <label for="tt-f5">{{ t('timetable.first_period') }}</label>
            <select id="tt-f5" v-model="form.start_time" required @change="startPicked">
              <option v-for="b in bells" :key="b.number" :value="b.start_time">{{ b.number }}. ({{ fmtClock(b.start_time) }}–{{ fmtClock(b.end_time) }})</option>
            </select>
          </div>
          <div class="field">
            <label for="tt-f6">{{ t('timetable.last_period') }}</label>
            <select id="tt-f6" v-model="form.end_time" required>
              <option v-for="b in bells.filter((x) => x.end_time > form.start_time)" :key="b.number" :value="b.end_time">
                {{ b.number }}. ({{ fmtClock(b.start_time) }}–{{ fmtClock(b.end_time) }})
              </option>
            </select>
          </div>
        </div>
        <div v-else class="row">
          <div class="field">
            <label for="tt-f5">{{ t('timetable.start') }}</label>
            <DateTimeField id="tt-f5" v-model="form.start_time" type="time" required />
          </div>
          <div class="field">
            <label for="tt-f6">{{ t('timetable.end') }}</label>
            <DateTimeField id="tt-f6" v-model="form.end_time" type="time" required />
          </div>
        </div>
        <div class="field">
          <label for="tt-f7">{{ t('common.room') }}</label>
          <select id="tt-f7" v-model="form.room_id">
            <option value="">{{ t('timetable.no_room') }}</option>
            <option v-for="r in rooms" :key="r.id" :value="r.id">{{ roomLabel.get(r.id) ?? r.name }}</option>
          </select>
        </div>
        <div class="field">
          <label>{{ t('timetable.by.teacher') }}</label>
          <RemotePicker v-model="form.teacher_id" :search="searchTeachers" :label="userLabel" :initial="weeklyTeacher" />
          <button v-if="form.teacher_id" type="button" class="ghost small" @click="form.teacher_id = ''">{{ t('timetable.no_teacher') }}</button>
        </div>
      </template>

      <div class="modal-foot">
        <button v-if="dlg.entry && scope === 'weekly'" type="button" class="danger" :disabled="saving" @click="removeLesson">{{ t('common.delete') }}</button>
        <button type="button" class="ghost" @click="dlg = null">{{ t('common.cancel') }}</button>
        <button :disabled="saving">{{ t('common.save') }}</button>
      </div>
    </form>
  </Modal>
</template>

<style scoped>
.weeks {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.weeks input,
.weeks select {
  width: auto;
}
.bells {
  width: auto;
}
.bells input {
  width: auto;
}
.bells input[type='number'] {
  width: 70px;
}
@media (max-width: 600px) {
  /* Narrow enough that a phone shows the whole row, the button at its end too. */
  .bells th,
  .bells td {
    padding: 6px 2px;
  }
  .bells input {
    width: 108px;
    padding: 8px 4px;
  }
  .bells input[type='number'] {
    width: 44px;
  }
}
.bell-buttons {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}
.lessons {
  max-height: 40vh;
  margin: 0;
  padding-left: 20px;
  overflow-y: auto;
}
.week-title {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0 0 10px;
}
.week {
  display: grid;
  /* Narrower than this, long subjects break in half: the week scrolls sideways instead. */
  grid-template-columns: repeat(var(--days), minmax(140px, 1fr));
  gap: 10px;
  overflow-x: auto;
}
.week.loading {
  opacity: 0.6;
}
.day {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  padding: 8px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.day.today {
  border-color: var(--accent);
}
.day.off {
  background: var(--bg-soft);
}
.day h2 {
  margin: 0;
  font-size: 15px;
}
.day-link {
  padding: 0;
  font: inherit;
  color: inherit;
  text-align: left;
  background: none;
  border: 0;
}
.day-link:hover {
  text-decoration: underline;
}
.day p {
  margin: 0;
}
.lesson {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 2px;
  width: 100%;
  padding: 8px 10px;
  font: inherit;
  font-size: 13px;
  text-align: left;
  white-space: normal;
  overflow-wrap: break-word;
  hyphens: auto;
  color: var(--text);
  background: var(--accent-soft);
  border: 1px solid transparent;
  border-left: 3px solid var(--accent);
  border-radius: 6px;
}
button.lesson:hover {
  border-color: var(--accent);
}
.lesson .time {
  color: var(--muted);
  font-variant-numeric: tabular-nums;
}
.lesson .subject {
  font-size: 14px;
}
.lesson .badge {
  white-space: normal;
}
.lesson.cancelled {
  background: var(--bg-soft);
  border-left-color: var(--muted);
}
.lesson.cancelled .subject {
  text-decoration: line-through;
}
.scope {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
  padding: 10px 12px;
  border: 1px solid var(--border);
  border-radius: 8px;
}
/* On the border, half of the legend sticks out of the dialog's scrolling body and is cut off. */
.scope legend {
  float: left;
  width: 100%;
  padding: 0;
}
.check input {
  width: auto;
}
@media (width<=860px) {
  .week {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
