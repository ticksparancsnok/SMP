<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Where the users' files are (GET /files/storage), inside the My files settings card
// (SettingsView). Read-only: tools/files-storage.sh on the SMP server changes it.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { api, errorText } from '../api/client'
import type { FilesStorage } from '../api/types'
import { fmtBytes, fmtDate, fmtRelative } from '../format'
import { t, tOr } from '../i18n'

const storage = ref<FilesStorage | null>(null)
const loadError = ref('')

// The server checks a file server every 30 s: reading again each minute keeps the panel current.
const RELOAD_MS = 60_000
let timer: number | undefined
let gone = false

async function load() {
  window.clearTimeout(timer)
  try {
    storage.value = await api.get<FilesStorage>('/files/storage')
    loadError.value = ''
  } catch (e) {
    loadError.value = errorText(e)
  }
  if (!gone) timer = window.setTimeout(load, RELOAD_MS)
}

onMounted(load)
onBeforeUnmount(() => {
  gone = true
  window.clearTimeout(timer)
})

/** A file server (nfs / smb / path) has a check; the files on this server have none. */
const external = () => !!storage.value && ['nfs', 'smb', 'path'].includes(storage.value.kind)
</script>

<template>
  <div class="stack">
    <h3>{{ t('files.storage.title') }}</h3>
    <div v-if="loadError" class="alert err">{{ loadError }}</div>

    <template v-if="storage">
      <div class="chips">
        <span class="badge info">{{ tOr(`files.storage.kind.${storage.kind}`, storage.kind) }}</span>
        <span v-if="external()" class="badge" :class="storage.reachable ? 'ok' : 'danger'">
          {{ storage.reachable ? t('files.storage.reachable') : t('files.storage.unreachable') }}
        </span>
        <span v-if="storage.address" class="small" style="min-width: 0">
          {{ t('files.storage.address') }}: <span class="mono" style="overflow-wrap: anywhere">{{ storage.address }}</span>
        </span>
      </div>
      <p class="muted small" style="margin: 0">{{ tOr(`files.storage.help.${storage.kind}`, '') }}</p>
      <div v-if="storage.free_bytes != null && storage.total_bytes" class="small">
        {{ t('files.storage.free', { free: fmtBytes(storage.free_bytes), total: fmtBytes(storage.total_bytes) }) }}
      </div>
      <div v-if="external() && storage.checked_at" class="small muted">
        {{ t('files.storage.checked', { at: fmtDate(storage.checked_at), ago: fmtRelative(storage.checked_at) }) }}
      </div>
      <div v-if="storage.problem" class="alert err" style="margin: 0">
        {{ t('files.storage.problem', { problem: storage.problem }) }}
      </div>
      <p class="muted small" style="margin: 0">{{ t('files.storage.change') }}</p>
    </template>
  </div>
</template>
