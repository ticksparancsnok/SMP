<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onMounted, reactive, ref, shallowRef, useId, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api, errorText } from '../api/client'
import type { AuditEntry, Building } from '../api/types'
import DateTimeField from '../components/DateTimeField.vue'
import Pager from '../components/Pager.vue'
import { fmtDate, fromLocalInput } from '../format'
import { t } from '../i18n'
import { usePageSize } from '../paging'
import { canAnywhere } from '../session'

const route = useRoute()
const uid = useId()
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

let loadSeq = 0 // only the newest request's answer counts (an older one may be for the filters before)
async function load() {
  const mine = ++loadSeq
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
    if (mine !== loadSeq) return
    more.value = rows.length > limit.value
    entries.value = rows.slice(0, limit.value)
    cursors[index + 1] = entries.value.at(-1)?.id
    error.value = ''
  } catch (e) {
    if (mine === loadSeq) error.value = errorText(e)
  }
}

/** Entries only carry the target's id; the name is shown when the details happen to hold one (name, hostname...). */
function targetName(e: AuditEntry): string {
  for (const k of ['name', 'hostname', 'username', 'domain', 'room']) {
    const v = e.details?.[k]
    if (typeof v === 'string' && v) return v
  }
  return ''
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
      <label :for="`${uid}-action`">{{ t('audit.action_filter') }}</label>
      <input :id="`${uid}-action`" v-model="filters.action" class="mono" placeholder="core.user." autocomplete="off" autocapitalize="none" spellcheck="false" />
    </div>
    <div class="field">
      <label :for="`${uid}-target`">{{ t('audit.target_type') }}</label>
      <input :id="`${uid}-target`" v-model="filters.target_type" class="mono" placeholder="device" autocomplete="off" autocapitalize="none" spellcheck="false" />
    </div>
    <div v-if="buildings.length > 1" class="field">
      <label :for="`${uid}-building`">{{ t('audit.building') }}</label>
      <select :id="`${uid}-building`" v-model="filters.building_id">
        <option value="">{{ t('audit.all_buildings') }}</option>
        <option v-for="b in buildings" :key="b.id" :value="b.id">{{ b.name }}</option>
      </select>
    </div>
    <div class="field">
      <label :for="`${uid}-since`">{{ t('audit.since') }}</label>
      <DateTimeField :id="`${uid}-since`" v-model="filters.since" type="datetime-local" />
    </div>
    <div class="field">
      <label :for="`${uid}-until`">{{ t('audit.until') }}</label>
      <DateTimeField :id="`${uid}-until`" v-model="filters.until" type="datetime-local" />
    </div>
    <button>{{ t('audit.filter') }}</button>
  </form>

  <div v-if="error" class="alert err">{{ error }}</div>

  <div class="card table-wrap">
    <table class="stack">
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
          <td class="small nowrap" :data-label="t('audit.time')">{{ fmtDate(e.at) }}</td>
          <td class="nowrap" :data-label="t('audit.who')">{{ e.actor_name || e.actor_type }}</td>
          <td class="nowrap" :data-label="t('audit.action')">
            <a href="#" class="mono" @click.prevent="(filters.action = e.action), firstPage()">{{ e.action }}</a>
          </td>
          <td class="mono small" :data-label="t('audit.target')" :title="e.target_id ?? undefined">
            <template v-if="e.target_type || e.target_id">{{ e.target_type }}<br />{{ targetName(e) || e.target_id }}</template>
            <template v-else>–</template>
          </td>
          <td class="small" :data-label="t('audit.building')">{{ (e.building_ids ?? []).map((id) => buildingName.get(id) ?? id).join(', ') || '–' }}</td>
          <td :data-label="t('audit.details')" style="max-width: 360px">
            <details v-if="Object.keys(e.details).length">
              <summary style="white-space: nowrap">{{ t('audit.open') }}</summary>
              <pre class="json">{{ JSON.stringify(e.details, null, 2) }}</pre>
            </details>
            <template v-else>–</template>
          </td>
          <td class="mono small nowrap" data-label="IP">{{ e.ip || '–' }}</td>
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

<style scoped>
/* In the phone card layout the value column is narrow: let long codes and addresses wrap there. */
@media (width<=600px) {
  td.nowrap {
    white-space: normal;
  }
  /* the card's values are right-aligned: the JSON block is not */
  pre.json {
    text-align: left;
  }
}
</style>
