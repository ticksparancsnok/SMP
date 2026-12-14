<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// A teacher's "Allowed sites" for one room (Monitoring page): sites added on top of the
// room's "allow only" DNS policy for a while. Without such a policy running, the server
// still keeps the list, so a site can be prepared (it lasts `minutes`).
import { onMounted, ref } from 'vue'
import { api, errorText } from '../api/client'
import type { RoomAllowed, RoomAllowedItem as AllowedItem } from '../api/types'
import { fmtDate } from '../format'
import { t } from '../i18n'
import Modal from './Modal.vue'

const props = defineProps<{ roomId: string; roomName: string }>()
const emit = defineEmits<{ close: [] }>()

const base = `/dns/rooms/${props.roomId}/allowed`
const data = ref<RoomAllowed | null>(null)
const error = ref('')
const busy = ref(false)
const name = ref('')
const minutes = ref(45)

async function load() {
  try {
    data.value = await api.get<RoomAllowed>(base)
  } catch (e) {
    error.value = errorText(e)
  }
}

async function run(fn: () => Promise<unknown>) {
  busy.value = true
  error.value = ''
  try {
    await fn()
    await load()
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}

const add = () =>
  run(async () => {
    // while allow-only runs, the site lasts until it ends: the server ignores `minutes`
    await api.post(base, data.value?.allow_only ? { name: name.value } : { name: name.value, minutes: minutes.value })
    name.value = ''
  })
const remove = (item: AllowedItem) => run(() => api.del(`${base}/${item.id}`))

onMounted(load)
</script>

<template>
  <Modal :title="t('allowed_sites.title', { room: roomName })" @close="emit('close')">
    <div class="stack">
      <div v-if="error" class="alert err">{{ error }}</div>
      <template v-if="data">
        <p v-if="data.allow_only" class="alert ok" style="margin: 0">
          {{ data.ends_at ? t('allowed_sites.on_until', { time: fmtDate(data.ends_at) }) : t('allowed_sites.on') }}
        </p>
        <p v-else class="muted" style="margin: 0">{{ t('allowed_sites.off') }}</p>
        <div v-if="data.too_old.length" class="alert warn" style="margin: 0">
          {{ t('allowed_sites.too_old', { hosts: data.too_old.join(', ') }) }}
        </div>

        <form class="spread" style="gap: 8px; align-items: end" @submit.prevent="add">
          <div class="field" style="flex: 1; margin: 0">
            <label for="allowed-name">{{ t('allowed_sites.site') }}</label>
            <input id="allowed-name" v-model="name" class="mono" placeholder="example.com" required maxlength="253" autofocus />
          </div>
          <div v-if="!data.allow_only" class="field compact" style="margin: 0">
            <label for="allowed-minutes">{{ t('allowed_sites.minutes') }}</label>
            <input id="allowed-minutes" v-model.number="minutes" type="number" min="1" max="720" style="width: 80px" required />
          </div>
          <button :disabled="busy">{{ t('allowed_sites.add') }}</button>
        </form>
        <p class="muted small" style="margin: 0">
          {{ data.allow_only ? t('allowed_sites.hint_on') : t('allowed_sites.hint_off') }}
        </p>

        <p v-if="!data.items.length" class="empty">{{ t('allowed_sites.none') }}</p>
        <div v-else class="table-wrap">
          <table class="stack">
            <thead>
              <tr>
                <th>{{ t('allowed_sites.site') }}</th>
                <th>{{ t('allowed_sites.expires') }}</th>
                <th>{{ t('allowed_sites.added_by') }}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="i in data.items" :key="i.id">
                <td class="mono" :data-label="t('allowed_sites.site')">{{ i.name }}</td>
                <td class="nowrap" :data-label="t('allowed_sites.expires')">{{ fmtDate(i.expires_at) }}</td>
                <td :data-label="t('allowed_sites.added_by')">{{ i.created_by ?? '–' }}</td>
                <td><button class="ghost small" :disabled="busy" @click="remove(i)">{{ t('allowed_sites.remove') }}</button></td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>
    </div>
  </Modal>
</template>
