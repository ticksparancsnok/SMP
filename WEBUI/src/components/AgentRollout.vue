<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Staged agent rollout: new builds go to the pilot computers first, then to everyone.
// Read-only without agent.rollout.manage (managers see the state, school managers change it).
import { computed, onMounted, reactive, ref } from 'vue'
import { api, errorText } from '../api/client'
import type { components } from '../api/schema'
import type { Device, Page, Room } from '../api/types'
import { fmtRelative, roomLabels } from '../format'
import { t } from '../i18n'
import { ask } from '../notify'
import { canAnywhere } from '../session'
import RemotePicker from './RemotePicker.vue'

type Rollout = components['schemas']['RolloutOut']

const props = defineProps<{ rooms: Room[] }>()
// Two buildings may each have a room of the same name: such rooms are told apart by their building.
const roomLabel = computed(() => roomLabels(props.rooms))

const canManage = computed(() => canAnywhere('agent.rollout.manage'))
const data = ref<Rollout | null>(null)
const error = ref('')
const busy = ref(false)
const names = reactive<Record<string, string>>({}) // device id -> hostname, for the chips
const form = reactive({ staged: false, roomIds: [] as string[], deviceIds: [] as string[] })

function apply(r: Rollout) {
  data.value = r
  form.staged = r.staged_rollout
  form.roomIds = [...r.pilot_room_ids]
  form.deviceIds = [...r.pilot_device_ids]
  for (const d of r.pilot_devices) names[d.id] = d.hostname
}
async function run(call: () => Promise<Rollout>) {
  busy.value = true
  try {
    apply(await call())
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}
onMounted(() => run(() => api.get<Rollout>('/agent/rollout')))

const save = () =>
  run(() =>
    api.put<Rollout>('/agent/rollout', {
      staged_rollout: form.staged,
      pilot_room_ids: form.roomIds,
      pilot_device_ids: form.deviceIds,
    }),
  )

const toggle = (list: string[], id: string) => (list.includes(id) ? list.splice(list.indexOf(id), 1) : list.push(id))
const searchDevices = (q: string, limit: number) => api.get<Page<Device>>('/devices', { q, limit })
const deviceLabel = (d: Device) => `${d.hostname}${d.mac ? ` (${d.mac})` : ''}`
function addDevice(id: string) {
  if (id && !form.deviceIds.includes(id)) form.deviceIds.push(id)
}

const buildVersion = computed(() => Object.values(data.value?.builds ?? {})[0] ?? '')
const canPromote = computed(
  () => canManage.value && !!data.value?.staged_rollout && !!buildVersion.value && buildVersion.value !== data.value.promoted_version,
)
async function promote() {
  if (!(await ask(t('rollout.confirm_promote', { version: buildVersion.value }), { danger: true }))) return
  run(() => api.post<Rollout>('/agent/rollout/promote', { version: buildVersion.value }))
}
</script>

<template>
  <!-- collapsed: it is rarely needed and would fill the first screen above the device list -->
  <details class="card rollout">
    <summary>
      <strong>{{ t('rollout.title') }}</strong>
      <span v-if="data" class="muted small">
        · {{ t('rollout.builds') }}: {{ Object.values(data.builds).join(', ') || '–' }}
        · {{ t('rollout.promoted') }}: {{ data.promoted_version || '–' }}
      </span>
      <span v-if="error" class="badge danger">{{ error }}</span>
    </summary>
    <p class="muted small">{{ t('rollout.intro') }}</p>
    <div v-if="error" class="alert err">{{ error }}</div>
    <p v-if="!data && !error" class="muted">{{ t('common.loading') }}</p>
    <div v-if="data" class="stack">
      <label class="check">
        <input v-model="form.staged" type="checkbox" :disabled="!canManage" /> {{ t('rollout.staged') }}
      </label>
      <p class="small">
        {{ t('rollout.builds') }}:
        <strong class="mono">{{ Object.entries(data.builds).map(([p, v]) => `${p} ${v}`).join(', ') || '–' }}</strong>
        · {{ t('rollout.promoted') }}: <strong class="mono">{{ data.promoted_version || '–' }}</strong>
      </p>
      <div class="field">
        <label>{{ t('rollout.pilot_rooms') }}</label>
        <div class="chips">
          <label
            v-for="r in rooms"
            :key="r.id"
            class="check badge"
            :class="{ info: form.roomIds.includes(r.id) }"
            :style="{ cursor: canManage ? 'pointer' : 'default' }"
          >
            <input type="checkbox" :checked="form.roomIds.includes(r.id)" :disabled="!canManage" style="display: none" @change="toggle(form.roomIds, r.id)" />{{ roomLabel.get(r.id) ?? r.name }}
          </label>
        </div>
      </div>
      <div class="field">
        <label>{{ t('rollout.pilot_devices') }}</label>
        <div class="chips">
          <label v-for="id in form.deviceIds" :key="id" class="check badge info" :style="{ cursor: canManage ? 'pointer' : 'default' }">
            <input type="checkbox" checked :disabled="!canManage" style="display: none" @change="toggle(form.deviceIds, id)" />
            {{ names[id] ?? '?' }}<template v-if="canManage"> ✕</template>
          </label>
          <span v-if="!form.deviceIds.length" class="muted small">–</span>
        </div>
        <RemotePicker
          v-if="canManage"
          model-value=""
          :search="searchDevices"
          :label="deviceLabel"
          @update:model-value="addDevice"
        />
      </div>
      <div v-if="canManage" class="actions">
        <button :disabled="busy" @click="save">{{ t('common.save') }}</button>
        <button v-if="canPromote" class="danger" :disabled="busy" @click="promote">{{ t('rollout.promote', { version: buildVersion }) }}</button>
      </div>
      <div v-if="data.pilot_devices.length" class="table-wrap">
        <table class="stack">
          <thead>
            <tr>
              <th>{{ t('devices.device') }}</th>
              <th>{{ t('common.room') }}</th>
              <th>{{ t('rollout.agent_version') }}</th>
              <th>{{ t('devices.last_seen') }}</th>
              <th>{{ t('rollout.on_current') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="d in data.pilot_devices" :key="d.id">
              <td :data-label="t('devices.device')"><strong class="mono nowrap">{{ d.hostname }}</strong></td>
              <td :data-label="t('common.room')">{{ (d.room_id && roomLabel.get(d.room_id)) || '–' }}</td>
              <td class="mono nowrap" :data-label="t('rollout.agent_version')">{{ d.agent_version ?? '–' }}</td>
              <td :data-label="t('devices.last_seen')">{{ fmtRelative(d.last_seen_at) }}</td>
              <td :data-label="t('rollout.on_current')"><span class="badge" :class="d.on_current_build ? 'ok' : 'warning'">{{ d.on_current_build ? '✓' : '✗' }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="small">
        {{ t('rollout.fleet') }}:
        <span v-for="f in data.fleet" :key="f.agent_version ?? ''" class="badge">{{ f.agent_version ?? '?' }}: {{ f.devices }}</span>
        <span v-if="!data.fleet.length">–</span>
      </p>
    </div>
  </details>
</template>

<style scoped>
.rollout > summary {
  cursor: pointer;
}
</style>
