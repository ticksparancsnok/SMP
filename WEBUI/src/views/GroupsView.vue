<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onMounted, reactive, ref, shallowRef } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { api, errorText } from '../api/client'
import type { Building, Group, Member, Page, User } from '../api/types'
import Modal from '../components/Modal.vue'
import Pager from '../components/Pager.vue'
import { GROUP_KINDS, groupKindLabel, TEACHING_ROLES } from '../format'
import { t } from '../i18n'
import { ask, saved } from '../notify'
import { usePage, useServerPage } from '../paging'
import { can, canAnywhere, canInBuilding } from '../session'

const groups = shallowRef<Group[]>([])
// ?ids=a,b&for=Name (the Users table's "+N more"): only those groups, until "Show all"
const route = useRoute()
const onlyIds = computed(() => (typeof route.query.ids === 'string' && route.query.ids ? new Set(route.query.ids.split(',')) : null))
const shown = computed(() => (onlyIds.value ? groups.value.filter((g) => onlyIds.value?.has(g.id)) : groups.value))
const groupPage = usePage(shown, { key: 'groups', resetOn: [onlyIds] })
const error = ref('')
// A manager writes the groups of their buildings (the permission exists per building).
const canWrite = computed(() => canAnywhere('core.groups.write'))
// longest new group name: the server's smp/core/group_names.py NAME_MAX (it fits a badge on a phone)
const NAME_MAX = 32
const orgWide = computed(() => can('core.groups.write'))
/** The server's rule: school-wide writers, else only when every building of the group is one of the writer's. */
const editable = (g: Group) =>
  orgWide.value || (g.building_ids.length > 0 && g.building_ids.every((id) => canInBuilding('core.groups.write', id)))
const buildings = shallowRef<Building[]>([])
const buildingName = (id: string) => buildings.value.find((b) => b.id === id)?.name
/** The buildings a group may be given: all for school-wide writers, else the manager's own. */
const writableBuildings = computed(() =>
  buildings.value.filter((b) => orgWide.value || canInBuilding('core.groups.write', b.id)),
)

async function load() {
  try {
    groups.value = await api.get<Group[]>('/groups')
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(() => {
  load()
  api.get<Building[]>('/buildings').then((b) => (buildings.value = b)).catch(() => {})
})

// ---------------------------------------------------------------- create / edit
const edit = ref<Group | null>(null)
const editOpen = ref(false)
const form = reactive({ name: '', kind: 'class', description: '', building_ids: [] as string[] })
const formError = ref('')

function openEdit(g: Group | null) {
  edit.value = g
  Object.assign(form, {
    name: g?.name ?? '',
    kind: g?.kind ?? 'class',
    description: g?.description ?? '',
    // none = school-wide (school-wide writers only); a manager starts with their only building
    building_ids: g
      ? [...g.building_ids]
      : !orgWide.value && writableBuildings.value.length === 1
        ? [writableBuildings.value[0]!.id]
        : [],
  })
  formError.value = ''
  editOpen.value = true
}

function toggleBuilding(id: string) {
  form.building_ids = form.building_ids.includes(id) ? form.building_ids.filter((b) => b !== id) : [...form.building_ids, id]
}

async function saveGroup() {
  if (!orgWide.value && !form.building_ids.length) {
    formError.value = t('groups.buildings_required')
    return
  }
  try {
    if (edit.value) await api.patch(`/groups/${edit.value.id}`, form)
    else await api.post('/groups', form)
    editOpen.value = false
    saved()
    load()
  } catch (e) {
    formError.value = errorText(e)
  }
}

async function remove(g: Group) {
  if (!(await ask(t('groups.confirm_delete', { name: g.name }), { danger: true }))) return
  try {
    await api.del(`/groups/${g.id}`)
    load()
  } catch (e) {
    error.value = errorText(e)
  }
}

// ---------------------------------------------------------------- class teachers
// Teachers responsible for the group (not members). They can issue new one-time
// passwords to its students.
const teachersOf = ref<Group | null>(null)
const selectedTeachers = ref(new Set<string>())
const teacherFilter = ref('')
const teacherError = ref('')
// Paged and searched on the server: a school can have any number of teachers.
const teacherPage = useServerPage(
  (limit, offset) => api.get<Page<User>>('/users', { role: [...TEACHING_ROLES], q: teacherFilter.value.trim(), limit, offset }),
  { key: 'groups.teachers', resetOn: [teacherFilter], onError: errorText },
)

async function openTeachers(row: Group) {
  await load() // saving replaces the whole list: start from the teachers it has now, not when the page was opened
  if (error.value) return
  const g = groups.value.find((x) => x.id === row.id)
  if (!g) return
  teachersOf.value = g
  teacherError.value = ''
  teacherFilter.value = ''
  selectedTeachers.value = new Set((g.teachers ?? []).map((t) => t.id))
  if (teacherPage.offset) teacherPage.offset = 0 // the page watcher loads
  else teacherPage.reload()
}

function toggleTeacher(id: string) {
  const s = new Set(selectedTeachers.value)
  if (s.has(id)) s.delete(id)
  else s.add(id)
  selectedTeachers.value = s
}

async function saveTeachers() {
  try {
    await api.put(`/groups/${teachersOf.value!.id}/teachers`, [...selectedTeachers.value])
    teachersOf.value = null
    saved()
    load()
  } catch (e) {
    teacherError.value = errorText(e)
  }
}

// ---------------------------------------------------------------- members
const membersOf = ref<Group | null>(null)
const selected = ref(new Set<string>())
// Saving replaces the whole membership, so it is only offered once the current
// members of the open group have loaded.
const membersLoaded = ref(false)
let membersRequest = 0 // bumped on every open: only the newest load counts
const memberFilter = ref('')
const memberError = ref('')
// Every user of the school can be picked, so this is paged and searched on the server.
const memberPage = useServerPage(
  (limit, offset) => api.get<Page<User>>('/users', { q: memberFilter.value.trim(), limit, offset }),
  { key: 'groups.members', resetOn: [memberFilter], onError: errorText },
)

async function openMembers(g: Group) {
  const mine = ++membersRequest
  membersOf.value = g
  selected.value = new Set()
  membersLoaded.value = false
  memberFilter.value = ''
  memberError.value = ''
  if (memberPage.offset) memberPage.offset = 0 // the page watcher loads
  else memberPage.reload()
  try {
    // the current members (a class: dozens) mark the checkboxes on every page
    const members = await api.get<Member[]>(`/groups/${g.id}/members`)
    if (mine !== membersRequest || !membersOf.value) return // closed, or another group opened meanwhile
    selected.value = new Set(members.map((m) => m.id))
    membersLoaded.value = true
  } catch (e) {
    if (mine === membersRequest) memberError.value = errorText(e)
  }
}

function toggle(id: string) {
  const s = new Set(selected.value)
  if (s.has(id)) s.delete(id)
  else s.add(id)
  selected.value = s
}

async function saveMembers() {
  if (!membersLoaded.value) return
  try {
    await api.put(`/groups/${membersOf.value!.id}/members`, [...selected.value])
    membersOf.value = null
    saved()
    load()
  } catch (e) {
    memberError.value = errorText(e)
  }
}
</script>

<template>
  <div class="page-head spread">
    <div>
      <h1>{{ t('nav./groups') }}</h1>
      <p>{{ t('groups.subtitle') }}</p>
    </div>
    <button v-if="canWrite" @click="openEdit(null)">{{ t('groups.new') }}</button>
  </div>
  <div v-if="error" class="alert err">{{ error }}</div>
  <div v-if="onlyIds" class="alert row" style="align-items: center; justify-content: space-between">
    <span>{{ t('groups.only_some', { count: shown.length, name: String(route.query.for ?? '') }) }}</span>
    <RouterLink to="/groups">{{ t('groups.show_all') }}</RouterLink>
  </div>

  <div class="card table-wrap">
    <table class="stack">
      <thead>
        <tr>
          <th>{{ t('common.name') }}</th>
          <th>{{ t('common.type') }}</th>
          <th>{{ t('common.description') }}</th>
          <th>{{ t('groups.buildings') }}</th>
          <th>{{ t('groups.members') }}</th>
          <th>{{ t('groups.teachers') }}</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="g in groupPage.rows" :key="g.id">
          <td :data-label="t('common.name')"><strong>{{ g.name }}</strong></td>
          <td :data-label="t('common.type')"><span class="badge">{{ groupKindLabel(g.kind) }}</span></td>
          <td class="muted" :data-label="t('common.description')"><div class="clamp" :title="g.description">{{ g.description }}</div></td>
          <td :data-label="t('groups.buildings')">
            <span v-if="!g.building_ids.length" class="muted">{{ t('groups.school_wide') }}</span>
            <div v-else class="chips">
              <span v-for="id in g.building_ids" :key="id" class="badge">{{ buildingName(id) ?? '?' }}</span>
            </div>
          </td>
          <td :data-label="t('groups.members')">{{ g.member_count }}</td>
          <td class="small" :data-label="t('groups.teachers')">{{ (g.teachers ?? []).map((t) => t.display_name || t.username).join(', ') || '–' }}</td>
          <td class="actions">
            <div class="actions">
              <button class="ghost small" @click="openMembers(g)">{{ t('groups.members') }}</button>
              <button v-if="editable(g)" class="ghost small" @click="openTeachers(g)">{{ t('groups.teachers') }}</button>
              <template v-if="editable(g)">
                <button class="ghost small" @click="openEdit(g)">{{ t('common.edit') }}</button>
                <button class="danger small" @click="remove(g)">{{ t('common.delete') }}</button>
              </template>
            </div>
          </td>
        </tr>
        <tr v-if="!groups.length">
          <td colspan="7" class="empty">{{ t('groups.empty') }}</td>
        </tr>
      </tbody>
    </table>
    <Pager v-model:offset="groupPage.offset" v-model:limit="groupPage.limit" :total="groupPage.total" />
  </div>

  <Modal v-if="editOpen" :title="edit ? t('groups.edit_title') : t('groups.new_title')" @close="editOpen = false">
    <form class="stack" @submit.prevent="saveGroup">
      <div v-if="formError" class="alert err">{{ formError }}</div>
      <div class="row" style="align-items: start">
        <div class="field">
          <label for="grp-f1">{{ t('common.name') }}</label>
          <input id="grp-f1" v-model="form.name" autocomplete="off" required :maxlength="NAME_MAX" :placeholder="t('groups.name_placeholder')" />
          <span class="muted small">{{ t('groups.name_hint', { max: NAME_MAX }) }}</span>
        </div>
        <div class="field">
          <label for="grp-f2">{{ t('common.type') }}</label>
          <select id="grp-f2" v-model="form.kind">
            <option v-for="k in GROUP_KINDS" :key="k" :value="k">{{ groupKindLabel(k) }}</option>
          </select>
        </div>
      </div>
      <div class="field">
        <label for="grp-f3">{{ t('common.description') }}</label>
        <input id="grp-f3" v-model="form.description" autocomplete="off" />
      </div>
      <div v-if="buildings.length" class="field">
        <label>{{ t('groups.buildings') }}</label>
        <div class="chips">
          <label
            v-for="b in writableBuildings"
            :key="b.id"
            class="check badge"
            :class="{ info: form.building_ids.includes(b.id) }"
            style="cursor: pointer"
          >
            <input type="checkbox" :checked="form.building_ids.includes(b.id)" style="display: none" @change="toggleBuilding(b.id)" />{{ b.name }}
          </label>
        </div>
        <span class="muted small">{{ orgWide ? t('groups.buildings_hint_org') : t('groups.buildings_hint_manager') }}</span>
      </div>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="editOpen = false">{{ t('common.cancel') }}</button>
        <button>{{ t('common.save') }}</button>
      </div>
    </form>
  </Modal>

  <Modal v-if="teachersOf" :title="t('groups.teachers_title', { name: teachersOf.name })" @close="teachersOf = null">
    <div class="stack">
      <p class="muted small" style="margin: 0">{{ t('groups.teachers_intro') }}</p>
      <div v-if="teacherError || teacherPage.error" class="alert err">{{ teacherError || teacherPage.error }}</div>
      <div class="row">
        <div class="field">
          <label for="grp-f4">{{ t('groups.filter') }}</label>
          <input id="grp-f4" v-model="teacherFilter" type="search" :placeholder="t('groups.filter_placeholder')" />
        </div>
      </div>
      <div class="check-list">
        <label v-for="t in teacherPage.rows" :key="t.id" class="check" style="padding: 3px 0">
          <input type="checkbox" :checked="selectedTeachers.has(t.id)" @change="toggleTeacher(t.id)" />
          {{ t.display_name || t.username }} <span class="muted small mono" style="white-space: nowrap">{{ t.username }}</span>
        </label>
        <p v-if="!teacherPage.rows.length && !teacherPage.loading" class="empty">
          {{ teacherFilter ? t('common.no_matches') : t('groups.no_teachers') }}
        </p>
      </div>
      <Pager v-model:offset="teacherPage.offset" v-model:limit="teacherPage.limit" :total="teacherPage.total" />
      <div class="modal-foot">
        <button class="ghost" @click="teachersOf = null">{{ t('common.cancel') }}</button>
        <button @click="saveTeachers">{{ t('common.save') }}</button>
      </div>
    </div>
  </Modal>

  <Modal v-if="membersOf" :title="t('groups.members_title', { name: membersOf.name })" @close="membersOf = null">
    <div class="stack">
      <div v-if="memberError || memberPage.error" class="alert err">{{ memberError || memberPage.error }}</div>
      <div class="field">
        <label for="grp-f5">{{ t('groups.filter') }}</label>
        <input id="grp-f5" v-model="memberFilter" type="search" :placeholder="t('groups.filter_placeholder')" />
      </div>
      <div class="check-list">
        <label v-for="u in memberPage.rows" :key="u.id" class="check" style="padding: 3px 0">
          <input type="checkbox" :checked="selected.has(u.id)" :disabled="!editable(membersOf) || !membersLoaded" @change="toggle(u.id)" />
          {{ u.display_name || u.username }} <span class="muted small mono" style="white-space: nowrap">{{ u.username }}</span>
        </label>
        <p v-if="!memberPage.rows.length && !memberPage.loading" class="empty">{{ t('common.no_matches') }}</p>
      </div>
      <Pager v-model:offset="memberPage.offset" v-model:limit="memberPage.limit" :total="memberPage.total" />
      <div class="modal-foot">
        <span class="muted small" style="margin-right: auto">{{ t('groups.selected', { count: selected.size }) }}</span>
        <button class="ghost" @click="membersOf = null">{{ t('common.close') }}</button>
        <button v-if="editable(membersOf)" :disabled="!membersLoaded" @click="saveMembers">{{ t('common.save') }}</button>
      </div>
    </div>
  </Modal>
</template>
