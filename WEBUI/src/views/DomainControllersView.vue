<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, errorText } from '../api/client'
import type { DcStatus } from '../api/types'
import { fmtStamp } from '../format'
import { t, tOr } from '../i18n'

const status = ref<DcStatus | null>(null)
const error = ref('')

async function load() {
  try {
    status.value = await api.get<DcStatus>('/domain-controllers')
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./domain-controllers') }}</h1>
    <p>{{ t('dc.subtitle') }}</p>
  </div>

  <div v-if="error" class="alert err">{{ error }}</div>

  <template v-if="status">
    <div v-if="status.mode !== 'samba'" class="alert">{{ t(`dc.mode.${status.mode}`) }}</div>

    <template v-else>
      <div v-if="status.state === 'unknown'" class="alert warn" role="status">{{ t('dc.unknown') }}</div>
      <div v-else-if="status.state === 'stale'" class="alert warn" role="status">
        {{ t('dc.stale', { at: fmtStamp(status.generated_at) }) }}
      </div>
      <div v-else-if="status.state === 'failing'" class="alert err" role="alert">{{ t('dc.failing') }}</div>
      <div v-if="status.error" class="alert err" role="alert">{{ t('dc.error', { error: status.error }) }}</div>
      <div v-if="status.unpublished_ips.length" class="alert warn" role="status">
        {{ t('dc.unpublished', { ips: status.unpublished_ips.join(', ') }) }}
      </div>
      <p v-if="status.generated_at" class="small">
        {{ t('dc.reported', { reporter: status.reporter, at: fmtStamp(status.generated_at) }) }}
      </p>

      <h2>{{ t('dc.controllers') }}</h2>
      <div class="card table-wrap">
        <table class="stack">
          <thead>
            <tr>
              <th>{{ t('dc.name') }}</th>
              <th>{{ t('dc.dns_name') }}</th>
              <th>{{ t('dc.ip') }}</th>
              <th>{{ t('dc.site') }}</th>
              <th>{{ t('dc.roles') }}</th>
              <th>{{ t('dc.published') }}</th>
              <th>{{ t('dc.replication') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="d in status.dcs" :key="d.name + d.dns_name">
              <td :data-label="t('dc.name')">{{ d.name }}</td>
              <td class="mono small" :data-label="t('dc.dns_name')">{{ d.dns_name }}</td>
              <td class="mono small" :data-label="t('dc.ip')">{{ d.ips.join(', ') || '–' }}</td>
              <td class="small" :data-label="t('dc.site')">{{ d.site }}</td>
              <td class="small" :data-label="t('dc.roles')">
                {{ d.roles.map((r) => tOr(`dc.role.${r}`, r)).join(', ') || '–' }}
              </td>
              <td :data-label="t('dc.published')">
                <span class="badge" :class="d.published ? 'ok' : 'warning'">
                  {{ d.published ? t('dc.yes') : t('dc.no') }}
                </span>
              </td>
              <td :data-label="t('dc.replication')">
                <span class="badge" :class="d.failing ? 'danger' : 'ok'">
                  {{ d.failing ? t('dc.repl.failing') : t('dc.repl.ok') }}
                </span>
              </td>
            </tr>
            <tr v-if="!status.dcs.length">
              <td colspan="7" class="empty">{{ t('dc.no_dcs') }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>{{ t('dc.links') }}</h2>
      <div class="card table-wrap">
        <table class="stack">
          <thead>
            <tr>
              <th>{{ t('dc.partner') }}</th>
              <th>{{ t('dc.direction') }}</th>
              <th>{{ t('dc.naming_context') }}</th>
              <th>{{ t('dc.last_success') }}</th>
              <th>{{ t('dc.failures') }}</th>
              <th>{{ t('dc.last_error') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(l, i) in status.replication" :key="i">
              <td :data-label="t('dc.partner')">{{ l.partner }}</td>
              <td class="small" :data-label="t('dc.direction')">{{ tOr(`dc.direction.${l.direction}`, l.direction) }}</td>
              <td class="mono small" :data-label="t('dc.naming_context')">{{ l.naming_context }}</td>
              <td class="small nowrap" :data-label="t('dc.last_success')">
                {{ l.last_success ? fmtStamp(l.last_success) : t('dc.never') }}
              </td>
              <td :data-label="t('dc.failures')">
                <span class="badge" :class="l.failing ? 'danger' : 'ok'">{{ l.consecutive_failures }}</span>
              </td>
              <td class="small" :data-label="t('dc.last_error')">{{ l.last_error || '–' }}</td>
            </tr>
            <tr v-if="!status.replication.length">
              <td colspan="6" class="empty">{{ t('dc.no_links') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>
  </template>
</template>
