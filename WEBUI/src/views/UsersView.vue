<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api, ApiError, errorText } from '../api/client'
import type { Building, DirectoryWarning, Group, Page, PasswordReset, Room, User } from '../api/types'
import ImportDialog from '../components/ImportDialog.vue'
import Modal from '../components/Modal.vue'
import OtpDisplay from '../components/OtpDisplay.vue'
import OtpSheet from '../components/OtpSheet.vue'
import Pager from '../components/Pager.vue'
import UserDialog from '../components/UserDialog.vue'
import { fmtDate, fmtRelative, groupLabels, roleLabel, roleScopeName, ROLES, warningText } from '../format'
import { locale, t } from '../i18n'
import { guardLeaving } from '../leaveGuard'
import { ask, saved as savedToast, toast } from '../notify'
import { usePageSize } from '../paging'
import { can, canAnywhere, session } from '../session'

const limit = usePageSize('users')
const users = ref<User[]>([])
// "Local only" means something only next to domain accounts (no domain: everyone is local)
const anyDomainAccount = computed(() => users.value.some((u) => u.auth_source === 'ldap'))
const total = ref(0)
const offset = ref(0)
const route = useRoute()
// a search result (Ctrl+K) opens this page with ?q=
const q = ref(typeof route.query.q === 'string' ? route.query.q : '')
const role = ref('')
const groupFilter = ref('')
const rooms = ref<Room[]>([])
const buildings = ref<Building[]>([])
const groups = ref<Group[]>([])
// Two buildings may each have a class of the same name: such classes are told apart by their buildings.
const groupLabel = computed(() => groupLabels(groups.value, buildings.value))
// roles: the rest open the user's edit dialog, which lists them all
const ROLES_SHOWN = 3
const roleText = (r: User['roles'][number]) => {
  const scope = roleScopeName(r, buildings.value, rooms.value)
  return roleLabel(r.role) + (scope ? ` – ${scope}` : '')
}
const GROUPS_SHOWN = 3 // per user in the table; the rest as "+N more": a tooltip, and a link to all of them on the Groups page
const error = ref('')
const dialog = ref<{ user: User | null } | null>(null)
// A manager writes users of their buildings only (permissions exist per building); the
// server says per user whether this one may be changed (can_edit).
const canWrite = computed(() => canAnywhere('core.users.write'))
const canImport = computed(() => canAnywhere('core.users.write') && canAnywhere('core.groups.write'))
// Login slips: admins for everyone, class teachers for their own students (server filters).
const canSlips = computed(() => canWrite.value || can('core.users.reset_class_password'))
const importOpen = ref(false)

// Class teachers (not admins) can issue a new one-time password to their students;
// the server marks those rows with can_reset_password.
const issued = ref<{ username: string; otp: string; until: string | null; warnings: DirectoryWarning[] } | null>(null)

async function teacherReset(u: User) {
  if (!(await ask(t('users.confirm_reset', { name: u.display_name || u.username }), { danger: true }))) return
  try {
    const r = await api.post<PasswordReset>(`/users/${u.id}/password`, {})
    if (r.one_time_password)
      issued.value = { username: u.username, otp: r.one_time_password, until: r.otp_expires_at ?? null, warnings: r.warnings }
    load()
  } catch (e) {
    error.value = errorText(e)
  }
}

// Select rows (kept across pages, cleared when the filter changes) and act on all of them.
const selected = ref(new Map<string, User>())
const pageSelected = computed(() => users.value.length > 0 && users.value.every((u) => selected.value.has(u.id)))
function toggleRow(u: User) {
  if (!selected.value.delete(u.id)) selected.value.set(u.id, u)
}
function togglePage() {
  const all = pageSelected.value
  for (const u of users.value) {
    if (all) selected.value.delete(u.id)
    else selected.value.set(u.id, u)
  }
}

// New one-time passwords: a confirmation with the count, then one request per person (the
// server checks each). shortcut: sequential, parallelize if a class of 30 takes too long.
const otpRun = ref<{ targets: User[]; skipped: number; done: number; running: boolean } | null>(null)
const sheet = ref<{ rows: { name: string; username: string; otp: string; until: string | null }[]; failed: { name: string; error: string }[]; warnings: string[] } | null>(null)
function bulkOtp() {
  // never yourself: it would end your session in the middle, and the new passwords would be lost
  const targets = [...selected.value.values()].filter((u) => u.can_reset_password && u.id !== session.me?.id)
  otpRun.value = { targets, skipped: selected.value.size - targets.length, done: 0, running: false }
}
async function runOtp() {
  const run = otpRun.value
  if (!run || run.running) return
  run.running = true
  const rows: NonNullable<typeof sheet.value>['rows'] = []
  const failed: NonNullable<typeof sheet.value>['failed'] = []
  const warnings: string[] = []
  let stopped = ''
  for (const u of run.targets) {
    const name = u.display_name || u.username
    if (stopped) {
      failed.push({ name, error: stopped }) // the domain controller is down: asking again only repeats it
      continue
    }
    try {
      const r = await api.post<PasswordReset>(`/users/${u.id}/password`, {})
      if (r.one_time_password) rows.push({ name, username: u.username, otp: r.one_time_password, until: r.otp_expires_at ?? null })
      for (const w of r.warnings ?? []) warnings.push(`${name}: ${warningText(w)}`)
    } catch (e) {
      failed.push({ name, error: errorText(e) })
      if (e instanceof ApiError && e.code === 'directory.unavailable') stopped = errorText(e)
    }
    run.done++
  }
  otpRun.value = null
  selected.value.clear()
  sheet.value = { rows, failed, warnings }
  load()
}
// The new passwords are shown only once: leaving the page must not lose them (a sign-out may).
guardLeaving(() => (otpRun.value?.running ? false : sheet.value?.rows.length ? t('otp.sheet_close') : null))

// Add to a group: the group's members plus the selected ones, in one request.
// shortcut: a member added by someone else between the GET and the PUT can be lost; add POST /groups/{id}/members/add if this bites.
const groupAdd = ref<{ gid: string; busy: boolean; error: string } | null>(null)
async function runGroupAdd() {
  const g = groupAdd.value
  if (!g?.gid || g.busy) return
  g.busy = true
  g.error = ''
  try {
    const members = await api.get<{ id: string }[]>(`/groups/${g.gid}/members`)
    const ids = new Set([...members.map((m) => m.id), ...selected.value.keys()])
    await api.put(`/groups/${g.gid}/members`, [...ids])
    toast(t('users.bulk_group_done', { count: selected.value.size, group: groupLabel.value.get(g.gid) ?? '' }))
    groupAdd.value = null
    selected.value.clear()
    load()
  } catch (e) {
    g.busy = false
    g.error = errorText(e)
  }
}
const exporting = ref(false)

const exportMenu = ref<HTMLDetailsElement | null>(null)
// An export holds at most this many users (the server's limit, smp/core/api/users.py): with more, say so.
const EXPORT_MAX = 20_000

/** Export exactly what the current filters show (all pages, not just this one).
 *  'list' = Név | Felhasználónév | Osztály; 'credentials' = the same plus each user's
 *  unused one-time password (login slips; admins only, audited). */
async function exportXlsx(kind: 'list' | 'credentials') {
  if (exportMenu.value) exportMenu.value.open = false
  exporting.value = true
  try {
    const path = kind === 'list' ? '/users/export.xlsx' : '/users/credentials.xlsx'
    // Column headers follow the UI language (import accepts either).
    await api.download(path, { q: q.value, role: role.value, group_id: groupFilter.value, lang: locale.value })
  } catch (e) {
    error.value = errorText(e)
  } finally {
    exporting.value = false
  }
}

function downloadSample() {
  api.download('/users/import-sample.xlsx', { lang: locale.value }).catch((e) => (error.value = errorText(e)))
}

function imported() {
  firstPage()
  if (canAnywhere('core.groups.read')) api.get<Group[]>('/groups').then((g) => (groups.value = g)).catch(() => {})
}


// Only the newest request's answer is shown: an older one (slower, for the filter as it
// was while typing) must not overwrite it.
let loadSeq = 0
async function load() {
  const mine = ++loadSeq
  try {
    const page = await api.get<Page<User>>('/users', {
      q: q.value,
      role: role.value,
      group_id: groupFilter.value,
      limit: limit.value,
      offset: offset.value,
    })
    if (mine !== loadSeq) return
    if (!page.items.length && offset.value > 0) {
      offset.value = Math.max(0, offset.value - limit.value) // the last one of the last page was deleted: the watcher loads
      return
    }
    users.value = page.items
    total.value = page.total
    error.value = ''
  } catch (e) {
    if (mine === loadSeq) error.value = errorText(e)
  }
}

/** Back to the first page after a filter change; the [limit, offset] watcher loads it. */
function firstPage() {
  if (offset.value) offset.value = 0
  else load()
}

let debounce: number | undefined
watch([q, role, groupFilter], () => {
  selected.value.clear()
  window.clearTimeout(debounce)
  debounce = window.setTimeout(firstPage, 250)
})
watch(() => route.query.q, (v) => (q.value = typeof v === 'string' ? v : ''))
// One watcher, so a page-size change (which also moves the offset) loads once.
watch([limit, offset], load)

onMounted(async () => {
  load()
  if (canAnywhere('core.rooms.read')) rooms.value = await api.get<Room[]>('/rooms').catch(() => [])
  if (canAnywhere('core.buildings.read')) buildings.value = await api.get<Building[]>('/buildings').catch(() => [])
  if (canAnywhere('core.groups.read')) groups.value = await api.get<Group[]>('/groups').catch(() => [])
})

async function remove(u: User) {
  if (!(await ask(t('users.confirm_delete', { username: u.username }), { danger: true }))) return
  try {
    await api.del(`/users/${u.id}`)
    selected.value.delete(u.id) // or the next action on the selected would be refused for it
    load()
  } catch (e) {
    error.value = errorText(e)
  }
}

function saved() {
  dialog.value = null
  savedToast()
  load()
}
</script>

<template>
  <div class="page-head spread">
    <div>
      <h1>{{ t('nav./users') }}</h1>
      <p>{{ t('users.subtitle') }}</p>
    </div>
    <div v-if="canWrite" class="row">
      <button @click="dialog = { user: null }">{{ t('users.new') }}</button>
    </div>
  </div>

  <div class="toolbar">
    <div class="field">
      <label for="usr-f1">{{ t('common.search') }}</label>
      <input id="usr-f1" v-model="q" autocomplete="off" autocapitalize="none" :placeholder="t('users.search_placeholder')" />
    </div>
    <div class="field">
      <label for="usr-f2">{{ t('users.role') }}</label>
      <select id="usr-f2" v-model="role">
        <option value="">{{ t('common.all') }}</option>
        <option v-for="r in ROLES.filter((x) => x !== 'guest' || session.me?.guests_available)" :key="r" :value="r">{{ roleLabel(r) }}</option>
      </select>
    </div>
    <div v-if="groups.length" class="field">
      <label for="usr-f3">{{ t('common.class_or_group') }}</label>
      <select id="usr-f3" v-model="groupFilter">
        <option value="">{{ t('common.all') }}</option>
        <option v-for="g in groups" :key="g.id" :value="g.id">{{ groupLabel.get(g.id) ?? g.name }}</option>
      </select>
    </div>
    <span class="grow"></span>
    <details ref="exportMenu" class="menu">
      <summary class="button ghost" :aria-disabled="exporting">{{ t('users.export') }}</summary>
      <div class="menu-items card">
        <p v-if="total > EXPORT_MAX" class="muted small" role="note">
          {{ t('users.export_capped', { max: EXPORT_MAX.toLocaleString(), total: total.toLocaleString() }) }}
        </p>
        <button type="button" class="ghost" @click="exportXlsx('list')">
          {{ t('users.export_list') }}
          <span class="muted small">{{ t('users.export_list_hint') }}</span>
        </button>
        <button v-if="canSlips" type="button" class="ghost" @click="exportXlsx('credentials')">
          {{ t('users.export_credentials') }}
          <span class="muted small">
            {{ t('users.export_credentials_hint') }}{{ canWrite ? '' : t('users.export_credentials_hint_own') }}
          </span>
        </button>
      </div>
    </details>
    <button v-if="canImport" class="ghost" :title="t('users.import_title')" @click="importOpen = true">
      {{ t('users.import') }}
    </button>
    <button class="ghost" :title="t('users.sample_title')" @click="downloadSample">{{ t('users.sample') }}</button>
  </div>

  <div v-if="error" class="alert err">{{ error }}</div>

  <div v-if="selected.size" class="toolbar">
    <strong>{{ t('common.selected', { count: selected.size }) }}</strong>
    <button class="ghost small" @click="selected.clear()">{{ t('common.clear_selection') }}</button>
    <span class="grow"></span>
    <button v-if="canSlips" class="small" @click="bulkOtp">{{ t('users.bulk_otp') }}</button>
    <button v-if="canAnywhere('core.groups.write')" class="small" @click="groupAdd = { gid: '', busy: false, error: '' }">
      {{ t('users.bulk_group') }}
    </button>
  </div>

  <div class="card table-wrap">
    <table class="stack">
      <thead>
        <tr>
          <th class="check-col">
            <input type="checkbox" :checked="pageSelected" :aria-label="t('common.select_page')" :title="t('common.select_page')" @change="togglePage" />
          </th>
          <th>{{ t('common.username') }}</th>
          <th>{{ t('common.name') }}</th>
          <th>{{ t('common.roles') }}</th>
          <th>{{ t('common.class_or_group') }}</th>
          <th>{{ t('common.status') }}</th>
          <th>{{ t('users.last_login') }}</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="u in users" :key="u.id">
          <td class="check-col" :data-label="t('common.select_row')">
            <input type="checkbox" :checked="selected.has(u.id)" :aria-label="t('common.select_row')" @change="toggleRow(u)" />
          </td>
          <td class="mono nowrap" :title="u.username" :data-label="t('common.username')">{{ u.username }}</td>
          <td :data-label="t('common.name')">
            {{ u.display_name }}<br v-if="u.email" /><span class="muted small">{{ u.email }}</span>
          </td>
          <td :data-label="t('common.roles')"><div class="chips">
            <span v-for="(r, i) in u.roles.slice(0, ROLES_SHOWN)" :key="i" class="badge info">{{ roleText(r) }}</span>
            <button
              v-if="u.roles.length > ROLES_SHOWN"
              type="button"
              class="badge info"
              :disabled="!canWrite || !u.can_edit"
              :title="u.roles.slice(ROLES_SHOWN).map(roleText).join(', ')"
              @click="dialog = { user: u }"
            >{{ t('common.more', { count: u.roles.length - ROLES_SHOWN }) }}</button>
          </div></td>
          <td :data-label="t('common.class_or_group')"><div class="chips">
            <span v-if="!u.groups.length" class="muted">–</span>
            <span v-for="g in u.groups.slice(0, GROUPS_SHOWN)" :key="g.id" class="badge">{{ groupLabel.get(g.id) ?? g.name }}</span>
            <RouterLink
              v-if="u.groups.length > GROUPS_SHOWN"
              class="badge"
              :to="{ path: '/groups', query: { ids: u.groups.map((g) => g.id).join(','), for: u.display_name || u.username } }"
              :title="u.groups.slice(GROUPS_SHOWN).map((g) => groupLabel.get(g.id) ?? g.name).join(', ')"
            >{{ t('common.more', { count: u.groups.length - GROUPS_SHOWN }) }}</RouterLink>
          </div></td>
          <td :data-label="t('common.status')">
            <div class="chips">
              <span v-if="u.disabled" class="badge danger">{{ t('users.disabled') }}</span>
              <span v-else class="badge ok">{{ t('common.active') }}</span>
              <span v-if="u.auth_source === 'ldap'" class="badge" :title="t('users.domain_account_title')">
                {{ t('users.domain_account') }}
              </span>
              <span v-if="u.local_only && anyDomainAccount" class="badge" :title="t('users.local_only_title')">
                {{ t('users.local_only') }}
              </span>
              <span
                v-if="u.otp_status === 'active'"
                class="badge info"
                :title="t('users.awaiting_activation_title', { until: fmtDate(u.otp_expires_at) })"
              >
                {{ t('users.awaiting_activation') }}
              </span>
              <span
                v-else-if="u.otp_status === 'expired'"
                class="badge danger"
                :title="t('users.otp_expired_title')"
              >
                {{ t('users.otp_expired') }}
              </span>
              <span
                v-else-if="u.must_change_password"
                class="badge warning"
                :title="t('users.must_change_title')"
              >
                {{ t('users.must_change') }}
              </span>
            </div>
          </td>
          <td class="muted nowrap" :data-label="t('users.last_login')">
            <!-- shown only to who manages the account (as the activation state); null otherwise, not "never" -->
            {{ u.can_reset_password ? fmtRelative(u.last_login_at) : '–' }}
          </td>
          <td class="actions">
            <div v-if="!canWrite && u.can_reset_password" class="actions">
              <button class="ghost small" @click="teacherReset(u)">{{ t('users.new_otp') }}</button>
            </div>
            <div v-if="canWrite" class="actions">
              <button
                class="ghost small"
                :disabled="!u.can_edit"
                :title="u.can_edit ? '' : t('code.users.not_editable')"
                @click="dialog = { user: u }"
              >{{ t('common.edit') }}</button>
              <button
                v-if="u.id !== session.me?.id"
                class="danger small"
                :disabled="!u.can_edit"
                :title="u.can_edit ? '' : t('code.users.not_editable')"
                @click="remove(u)"
              >{{ t('common.delete') }}</button>
            </div>
          </td>
        </tr>
        <tr v-if="!users.length">
          <td colspan="8" class="empty">{{ t('common.no_matches') }}</td>
        </tr>
      </tbody>
    </table>
    <Pager v-model:offset="offset" v-model:limit="limit" :total="total" />
  </div>

  <Modal v-if="issued" :title="t('users.new_otp')" :close-question="t('otp.close')" @close="issued = null">
    <div v-for="(w, i) in issued.warnings" :key="i" class="alert warn">{{ warningText(w) }}</div>
    <OtpDisplay :username="issued.username" :otp="issued.otp" :until="issued.until" />
    <div class="modal-foot">
      <button @click="issued = null">{{ t('common.done') }}</button>
    </div>
  </Modal>
  <Modal v-if="otpRun" :title="t('users.bulk_otp')" @close="otpRun!.running || (otpRun = null)">
    <div class="stack">
      <p v-if="otpRun.targets.length">{{ t('users.bulk_otp_confirm', { count: otpRun.targets.length }) }}</p>
      <p v-if="otpRun.skipped" class="muted small">{{ t('common.bulk_skipped', { count: otpRun.skipped }) }}</p>
      <p v-if="otpRun.running">{{ t('common.bulk_progress', { done: otpRun.done, count: otpRun.targets.length }) }}</p>
      <div class="modal-foot">
        <button class="ghost" :disabled="otpRun.running" @click="otpRun = null">{{ t('common.cancel') }}</button>
        <button class="danger" :disabled="otpRun.running || !otpRun.targets.length" @click="runOtp">{{ t('users.bulk_otp') }}</button>
      </div>
    </div>
  </Modal>
  <Modal v-if="groupAdd" :title="t('users.bulk_group_title', { count: selected.size })" @close="groupAdd = null">
    <div class="stack">
      <div v-if="groupAdd.error" class="alert err">{{ groupAdd.error }}</div>
      <div class="field">
        <label for="usr-g1">{{ t('common.class_or_group') }}</label>
        <select id="usr-g1" v-model="groupAdd.gid">
          <option value="" disabled></option>
          <option v-for="g in groups" :key="g.id" :value="g.id">{{ groupLabel.get(g.id) ?? g.name }}</option>
        </select>
      </div>
      <div class="modal-foot">
        <button class="ghost" @click="groupAdd = null">{{ t('common.cancel') }}</button>
        <button :disabled="!groupAdd.gid || groupAdd.busy" @click="runGroupAdd">{{ t('users.bulk_group') }}</button>
      </div>
    </div>
  </Modal>
  <OtpSheet v-if="sheet" :rows="sheet.rows" :failed="sheet.failed" :warnings="sheet.warnings" @close="sheet = null" />
  <ImportDialog v-if="importOpen" :buildings="buildings" @close="importOpen = false" @imported="imported" />
  <UserDialog v-if="dialog" :user="dialog.user" :rooms="rooms" :groups="groups" :buildings="buildings"
    @changed="load"
    @close="dialog = null" @saved="saved" />
</template>

<style scoped>
@media (width>600px) {
  .check-col {
    width: 1%;
  }
}
/* Phones: the three buttons share the row. */
@media (width<=600px) {
  .toolbar > .menu,
  .toolbar > button {
    flex: 1 1 auto;
  }
}
</style>
