<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api, errorText } from '../api/client'
import type { AuditEntry, Building } from '../api/types'
import Pager from '../components/Pager.vue'
import { fmtDate, fromLocalInput } from '../format'
import { t } from '../i18n'
import { usePageSize } from '../paging'
import { canAnywhere } from '../session'

const route = useRoute()
const filters = reactive({
  action: typeof route.query.action === 'string' ? route.query.action : '',
  target_type: '',
  building_id: '',
  since: '',
  until: '',
})
const entries = shallowRef<AuditEntry[]>([])
const more = ref(false)
const error = ref('')
const buildings = ref<Building[]>([])
const buildingName = computed(() => new Map(buildings.value.map((b) => [b.id, b.name])))

// Keyset paging (the log only grows, so there is no total/offset on the server):
// cursors[i] is the before_id that fetches page i, learned while paging forward.
const limit = usePageSize('audit')
const offset = ref(0)
let cursors: (number | undefined)[] = [undefined]

async function load() {
  const index = Math.floor(offset.value / limit.value)
  try {
    // One extra row tells whether there is a next page.
    const rows = await api.get<AuditEntry[]>('/audit', {
      action: filters.action.trim(),
      target_type: filters.target_type.trim(),
      building_id: filters.building_id,
      since: fromLocalInput(filters.since),
      until: fromLocalInput(filters.until),
      before_id: cursors[index],
      limit: limit.value + 1,
    })
    more.value = rows.length > limit.value
    entries.value = rows.slice(0, limit.value)
    cursors[index + 1] = entries.value.at(-1)?.id
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  }
}

/** New filters or page size: the cursors no longer apply, start over from the newest. */
function firstPage() {
  cursors = [undefined]
  if (offset.value) offset.value = 0
  else load()
}

watch([limit, offset], ([l], [prevLimit]) => {
  if (l !== prevLimit) firstPage()
  else load()
})
onMounted(async () => {
  if (canAnywhere('core.buildings.read')) buildings.value = await api.get<Building[]>('/buildings').catch(() => [])
  load()
})
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./audit') }}</h1>
    <p>{{ t('audit.subtitle') }}</p>
  </div>

  <form class="toolbar" @submit.prevent="firstPage">
    <div class="field">
      <label>{{ t('audit.action_filter') }}</label>
      <input v-model="filters.action" class="mono" placeholder="core.user." />
    </div>
    <div class="field">
      <label>{{ t('audit.target_type') }}</label>
      <input v-model="filters.target_type" class="mono" placeholder="device" />
    </div>
    <div v-if="buildings.length > 1" class="field">
      <label>{{ t('audit.building') }}</label>
      <select v-model="filters.building_id">
        <option value="">{{ t('audit.all_buildings') }}</option>
        <option v-for="b in buildings" :key="b.id" :value="b.id">{{ b.name }}</option>
      </select>
    </div>
    <div class="field">
      <label>{{ t('audit.since') }}</label>
      <input v-model="filters.since" type="datetime-local" />
    </div>
    <div class="field">
      <label>{{ t('audit.until') }}</label>
      <input v-model="filters.until" type="datetime-local" />
    </div>
    <button>{{ t('audit.filter') }}</button>
  </form>

  <div v-if="error" class="alert err">{{ error }}</div>

  <div class="card table-wrap">
    <table>
      <thead>
        <tr>
          <th>{{ t('audit.time') }}</th>
          <th>{{ t('audit.who') }}</th>
          <th>{{ t('audit.action') }}</th>
          <th>{{ t('audit.target') }}</th>
          <th>{{ t('audit.building') }}</th>
          <th>{{ t('audit.details') }}</th>
          <th>IP</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="e in entries" :key="e.id">
          <td class="small" style="white-space: nowrap">{{ fmtDate(e.at) }}</td>
          <td>{{ e.actor_name || e.actor_type }}</td>
          <td>
            <a href="#" class="mono" @click.prevent="(filters.action = e.action), firstPage()">{{ e.action }}</a>
          </td>
          <td class="mono small">{{ e.target_type }}<br />{{ e.target_id }}</td>
          <td class="small">{{ (e.building_ids ?? []).map((id) => buildingName.get(id) ?? id).join(', ') }}</td>
          <td style="max-width: 360px">
            <details v-if="Object.keys(e.details).length">
              <summary>{{ t('audit.open') }}</summary>
              <pre class="json">{{ JSON.stringify(e.details, null, 2) }}</pre>
            </details>
          </td>
          <td class="mono small">{{ e.ip }}</td>
        </tr>
        <tr v-if="!entries.length">
          <td colspan="7" class="empty">{{ t('audit.empty') }}</td>
        </tr>
      </tbody>
    </table>
    <Pager
      v-model:offset="offset"
      v-model:limit="limit"
      :total="null"
      :has-more="more"
      :shown="entries.length"
    />
  </div>
</template>
