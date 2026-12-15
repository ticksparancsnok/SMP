<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, errorText } from '../api/client'
import type { Versions } from '../api/types'
import { fmtStamp } from '../format'
import { t, tOr } from '../i18n'

const ORDER = ['release', 'server', 'WEBUI', 'agent', 'Site-blocker']

const data = ref<Versions | null>(null)
const error = ref('')

// The web interface runs in this browser: its own compiled-in version counts, not the server's file
const running = (k: string) => (k === 'WEBUI' ? __SMP_WEBUI_VERSION__ : data.value?.running[k])

// The server asks GitHub on the first visit and remembers the answer for hours.
onMounted(async () => {
  try {
    data.value = await api.get<Versions>('/versions')
  } catch (e) {
    error.value = errorText(e)
  }
})
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./versions') }}</h1>
    <p>{{ t('versions.subtitle') }}</p>
  </div>

  <div v-if="error" class="alert err">{{ error }}</div>

  <template v-if="data">
    <div v-if="data.error" class="alert warn" role="status">{{ t(`versions.error.${data.error}`) }}</div>
    <div v-else-if="data.update" class="alert ok" role="status">
      {{ t(`versions.update.${data.update.kind}`, { version: data.update.version }) }}
      <template v-if="data.update.published_at">
        {{ t('versions.published', { at: fmtStamp(data.update.published_at) }) }}.
      </template>
      <a :href="data.update.url" target="_blank" rel="noopener noreferrer">{{ t('versions.notes') }}</a>
    </div>
    <div v-else class="alert ok" role="status">{{ t('versions.up_to_date') }}</div>

    <div class="card table-wrap">
      <table class="stack">
        <thead>
          <tr>
            <th>{{ t('versions.component') }}</th>
            <th>{{ t('versions.running') }}</th>
            <th>{{ t('versions.available') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="k in ORDER.filter((k) => k in data!.running)" :key="k">
            <td :data-label="t('versions.component')">{{ tOr(`versions.name.${k}`, k) }}</td>
            <td class="mono" :data-label="t('versions.running')">{{ running(k) }}</td>
            <td class="mono" :data-label="t('versions.available')">
              {{ data.update && data.update.components[k] !== running(k) ? data.update.components[k] : '–' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <p v-if="data.checked_at" class="small">{{ t('versions.checked', { at: fmtStamp(data.checked_at) }) }}</p>
  </template>
</template>
