<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// State of the domain directory sync (GET /directory/status) with a "Sync now" button
// (POST /directory/sync). Shown inside the directory module's settings card (SettingsView),
// for whoever holds directory.manage. The buttons are type="button": the card is a <form>.
import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { api, errorText } from '../api/client'
import type { DirectoryRun, DirectoryStatus } from '../api/types'
import { fmtDate, fmtRelative } from '../format'
import { t, tOr } from '../i18n'

// `reload` changes when the settings were saved: the state may have changed with them.
const props = defineProps<{ reload?: number }>()

const status = ref<DirectoryStatus | null>(null)
const loadError = ref('')
const syncing = ref(false)
const result = ref<{ kind: 'ok' | 'warn' | 'err'; text: string } | null>(null)

const STATE_CLASS: Record<DirectoryStatus['state'], string> = {
  ok: 'ok',
  error: 'danger',
  idle: 'info',
  disabled: 'warning',
  dc_not_ready: 'warning',
  not_configured: 'closed',
}
// Long lists (hand-made objects) are cut: this is an overview, not an inventory.
const LIST_LIMIT = 50

let timer: number | undefined
let gone = false

async function load() {
  window.clearTimeout(timer)
  try {
    status.value = await api.get<DirectoryStatus>('/directory/status')
    loadError.value = ''
  } catch (e) {
    loadError.value = errorText(e)
  }
  // faster while a run is going on, so its result shows up soon
  if (!gone) timer = window.setTimeout(load, status.value?.running ? 3000 : 15000)
}

onMounted(load)
onBeforeUnmount(() => {
  gone = true
  window.clearTimeout(timer)
})
watch(
  () => props.reload,
  () => {
    load()
    // saving the settings starts a run (after a short delay): look again once it has begun
    window.setTimeout(() => !gone && load(), 3000)
  },
)

// External domain controller: SMP only reads it; `external` is the result of the last read.
const external = () => status.value?.mode === 'external'
const externalCounts = () => (status.value?.external ?? {}) as Record<string, number>
const externalErrors = () => ((status.value?.external ?? {}).errors ?? []) as string[]

const configured = () => !!status.value && status.value.state !== 'not_configured' && status.value.state !== 'dc_not_ready'
const canSync = () =>
  !!status.value && ['idle', 'ok', 'error'].includes(status.value.state) && !status.value.running && !syncing.value

/** What a run wrote, as a sentence ("added 2, changed 1, …"). */
function writesText(w: Record<string, number>): string {
  if (!Object.values(w).some((v) => v > 0)) return t('directory.writes_none')
  return t('directory.writes', { add: w.add, modify: w.modify, move: w.move, delete: w.delete, members: w.members })
}

/** Why a run could not run at all: its code translated, else the server's English text. */
const runError = (r: DirectoryRun) => (r.error_code ? tOr(`code.${r.error_code}`, r.error ?? '') : (r.error ?? ''))

async function syncNow() {
  syncing.value = true
  result.value = null
  try {
    const run = await api.post<DirectoryRun>('/directory/sync')
    if (run.ok)
      result.value = { kind: 'ok', text: external() ? t('directory.sync_ok_external') : t('directory.sync_ok', { writes: writesText(run.writes) }) }
    else result.value = { kind: 'warn', text: runError(run) || t('directory.sync_problems') }
  } catch (e) {
    result.value = { kind: 'err', text: errorText(e) }
  } finally {
    syncing.value = false
  }
  await load()
}
</script>

<template>
  <div class="stack">
    <h3>{{ t('directory.title') }}</h3>
    <div v-if="loadError" class="alert err">{{ loadError }}</div>

    <template v-if="status">
      <div class="chips">
        <span class="badge" :class="STATE_CLASS[status.state]">{{ tOr(`directory.state.${status.state}`, status.state) }}</span>
        <span v-if="external()" class="badge info">{{ t('directory.external.badge') }}</span>
        <span v-if="status.running" class="badge info">{{ t('directory.running') }}</span>
        <span v-if="status.domain" class="small" style="min-width: 0; overflow-wrap: anywhere">
          {{ t('directory.domain') }}: <span class="mono">{{ status.domain }}</span>
        </span>
      </div>
      <p class="muted small" style="margin: 0">{{ tOr(`directory.state_help.${status.state}`, '') }}</p>
      <p v-if="external()" class="muted small" style="margin: 0">{{ t('directory.external.help') }}</p>
      <p v-if="status.detail" class="muted small" style="margin: 0">{{ t('directory.detail', { detail: status.detail }) }}</p>

      <template v-if="configured()">
        <div>
          <button type="button" class="ghost" :disabled="!canSync()" @click="syncNow">
            {{ syncing ? t('directory.syncing') : t('directory.sync_now') }}
          </button>
        </div>
        <div v-if="result" class="alert" :class="result.kind">{{ result.text }}</div>

        <div class="stack" style="gap: 4px">
          <strong class="small">{{ t('directory.last_run') }}</strong>
          <template v-if="status.last_run">
            <div class="small">
              {{ fmtDate(status.last_run.at) }} ({{ fmtRelative(status.last_run.at) }})
              · {{ tOr(`directory.reason.${status.last_run.reason}`, status.last_run.reason) }}
              · {{ t('directory.duration', { seconds: status.last_run.duration_s }) }}
              <span class="badge" :class="status.last_run.ok ? 'ok' : 'danger'">
                {{ status.last_run.ok ? t('directory.run_ok') : t('directory.run_failed') }}
              </span>
            </div>
            <div v-if="!external()" class="small">{{ writesText(status.last_run.writes) }}</div>
            <div v-if="status.last_run.error" class="alert err" style="margin: 0">{{ runError(status.last_run) }}</div>
          </template>
          <div v-else class="small muted">{{ t('directory.no_run') }}</div>
        </div>

        <div class="small">{{ t('directory.last_success') }}: {{ status.last_success_at ? `${fmtDate(status.last_success_at)} (${fmtRelative(status.last_success_at)})` : '–' }}</div>
        <div v-if="status.next_run_at" class="small">{{ t('directory.next_run') }}: {{ fmtDate(status.next_run_at) }}</div>

        <div v-if="external() && status.external" class="small">
          {{ t('directory.external.last') }}: {{ t('directory.external.counts', externalCounts()) }}
        </div>
        <div v-else-if="!external()" class="chips">
          <span class="badge">{{ t('directory.count.users') }}: {{ status.mapped.users }}</span>
          <span v-if="status.mapped.pending_purge" class="badge">{{ t('directory.count.pending_purge') }}: {{ status.mapped.pending_purge }}</span>
          <span class="badge">{{ t('directory.count.computers') }}: {{ status.mapped.computers }}</span>
          <span v-if="status.mapped.computers_pending_purge" class="badge">
            {{ t('directory.count.computers_pending_purge') }}: {{ status.mapped.computers_pending_purge }}
          </span>
          <span class="badge">{{ t('directory.count.groups') }}: {{ status.mapped.groups }}</span>
          <span class="badge">{{ t('directory.count.ous') }}: {{ status.mapped.ous }}</span>
        </div>

        <details v-if="external() && externalErrors().length" open>
          <summary>{{ t('directory.errors', { count: externalErrors().length }) }}</summary>
          <p class="muted small">{{ t('directory.english_only') }}</p>
          <ul class="small" style="margin: 0; padding-left: 20px">
            <li v-for="(e, i) in externalErrors().slice(0, LIST_LIMIT)" :key="i">{{ e }}</li>
            <li v-if="externalErrors().length > LIST_LIMIT" class="muted">
              {{ t('directory.more', { count: externalErrors().length - LIST_LIMIT }) }}
            </li>
          </ul>
        </details>
        <details v-if="status.last_run?.errors.length" open>
          <summary>{{ t('directory.errors', { count: status.last_run.errors.length }) }}</summary>
          <p class="muted small">{{ t('directory.english_only') }}</p>
          <ul class="small" style="margin: 0; padding-left: 20px">
            <li v-for="(e, i) in status.last_run.errors.slice(0, LIST_LIMIT)" :key="i">{{ e }}</li>
            <li v-if="status.last_run.errors.length > LIST_LIMIT" class="muted">
              {{ t('directory.more', { count: status.last_run.errors.length - LIST_LIMIT }) }}
            </li>
          </ul>
        </details>
        <details v-if="status.last_run?.warnings.length">
          <summary>{{ t('directory.warnings', { count: status.last_run.warnings.length }) }}</summary>
          <p class="muted small">{{ t('directory.english_only') }}</p>
          <ul class="small" style="margin: 0; padding-left: 20px">
            <li v-for="(w, i) in status.last_run.warnings.slice(0, LIST_LIMIT)" :key="i">{{ w }}</li>
            <li v-if="status.last_run.warnings.length > LIST_LIMIT" class="muted">
              {{ t('directory.more', { count: status.last_run.warnings.length - LIST_LIMIT }) }}
            </li>
          </ul>
        </details>

        <details v-if="status.unmanaged.length">
          <summary>{{ t('directory.unmanaged', { count: status.unmanaged.length }) }}</summary>
          <p class="muted small">{{ t('directory.unmanaged_help') }}</p>
          <ul class="small" style="margin: 0; padding-left: 20px">
            <li v-for="(u, i) in status.unmanaged.slice(0, LIST_LIMIT)" :key="i">
              <span class="mono">{{ u.dn }}</span> <span class="muted">({{ tOr(`directory.unmanaged_kind.${u.kind}`, u.kind) }})</span>
            </li>
            <li v-if="status.unmanaged.length > LIST_LIMIT" class="muted">
              {{ t('directory.more', { count: status.unmanaged.length - LIST_LIMIT }) }}
            </li>
          </ul>
        </details>
        <details v-if="status.kept_ous.length">
          <summary>{{ t('directory.kept_ous', { count: status.kept_ous.length }) }}</summary>
          <p class="muted small">{{ t('directory.kept_ous_help') }}</p>
          <ul class="small" style="margin: 0; padding-left: 20px">
            <li v-for="(dn, i) in status.kept_ous.slice(0, LIST_LIMIT)" :key="i" class="mono">{{ dn }}</li>
            <li v-if="status.kept_ous.length > LIST_LIMIT" class="muted">
              {{ t('directory.more', { count: status.kept_ous.length - LIST_LIMIT }) }}
            </li>
          </ul>
        </details>
        <details v-if="status.not_managed_users.length">
          <summary>{{ t('directory.not_managed_users', { count: status.not_managed_users.length }) }}</summary>
          <p class="muted small">{{ t('directory.not_managed_users_help') }}</p>
          <ul class="small" style="margin: 0; padding-left: 20px">
            <li v-for="u in status.not_managed_users.slice(0, LIST_LIMIT)" :key="u.dn">
              <span class="mono">{{ u.sam }}</span><template v-if="u.display_name"> – {{ u.display_name }}</template>
            </li>
            <li v-if="status.not_managed_users.length > LIST_LIMIT" class="muted">
              {{ t('directory.more', { count: status.not_managed_users.length - LIST_LIMIT }) }}
            </li>
          </ul>
        </details>
      </template>
    </template>
  </div>
</template>
