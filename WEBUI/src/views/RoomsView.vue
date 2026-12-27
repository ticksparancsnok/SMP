<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onMounted, reactive, ref, shallowRef } from 'vue'
import { RouterLink } from 'vue-router'
import { api, errorText } from '../api/client'
import type { Building, Device, Page, Room } from '../api/types'
import Modal from '../components/Modal.vue'
import Pager from '../components/Pager.vue'
import SeatLayoutEditor from '../components/SeatLayoutEditor.vue'
import { t } from '../i18n'
import { ask, saved } from '../notify'
import { usePage } from '../paging'
import { can, canAnywhere, canInBuilding } from '../session'

const rooms = shallowRef<Room[]>([])
const roomPage = usePage(rooms, { key: 'rooms' })
const error = ref('')
// A manager writes rooms of their buildings only (the permission exists per building).
const canWrite = computed(() => canAnywhere('core.rooms.write'))
const canWriteRoom = (r: Room) => can('core.rooms.write', r.id)
// School-wide writers may leave a room without a building and set its subnets.
const orgWide = computed(() => can('core.rooms.write'))
const buildings = shallowRef<Building[]>([])
const writableBuildings = computed(() =>
  buildings.value.filter((b) => orgWide.value || canInBuilding('core.rooms.write', b.id)),
)

async function load() {
  try {
    rooms.value = await api.get<Room[]>('/rooms')
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(() => {
  load()
  api.get<Building[]>('/buildings').then((b) => (buildings.value = b)).catch(() => {})
})

const edit = ref<Room | null>(null)
const open = ref(false)
const form = reactive({ name: '', building_id: '', description: '', subnets: '' })
const formError = ref('')
// the prebuilt seat plan: off = the room has none (the Monitoring page then starts from the PCs' order)
const useLayout = ref(false)
const layout = ref<NonNullable<Room['layout']>>({ rows: 4, cols: 6, positions: {} })
const planEdited = ref(false) // seats moved by a tap or drag, which the dialog can't see itself
const roomDevices = shallowRef<{ id: string; hostname: string }[]>([])

async function loadRoomDevices(id: string) {
  try {
    const items = (await api.get<Page<Device>>('/devices', { room_id: id, limit: 2000 })).items
    if (edit.value?.id !== id) return // another room was opened meanwhile
    roomDevices.value = items
    // PCs that left the room since: their seats go, or the server refuses the whole plan
    const here = new Set(roomDevices.value.map((d) => d.id))
    const positions = Object.fromEntries(Object.entries(layout.value.positions).filter(([d]) => here.has(d)))
    layout.value = { ...layout.value, positions }
  } catch {
    roomDevices.value = [] // no right to read the PCs: the plan can still be sized
  }
}

function openEdit(r: Room | null) {
  edit.value = r
  Object.assign(form, {
    name: r?.name ?? '',
    // a new room starts in the only building a manager may use
    building_id: r?.building_id ?? (!orgWide.value && writableBuildings.value.length === 1 ? writableBuildings.value[0]!.id : ''),
    description: r?.description ?? '',
    subnets: (r?.subnets ?? []).join('\n'),
  })
  useLayout.value = !!r?.layout
  layout.value = r?.layout ? structuredClone(r.layout) : { rows: 4, cols: 6, positions: {} }
  roomDevices.value = []
  if (r) loadRoomDevices(r.id)
  formError.value = ''
  planEdited.value = false
  open.value = true
}

async function save() {
  const body = {
    name: form.name,
    building_id: form.building_id || null,
    description: form.description,
    layout: useLayout.value ? layout.value : null,
    // only school-wide writers may set subnets: the server refuses them from others
    ...(orgWide.value ? { subnets: form.subnets.split(/[\s,]+/).filter(Boolean) } : {}),
  }
  try {
    if (edit.value) await api.patch(`/rooms/${edit.value.id}`, body)
    else await api.post('/rooms', body)
    open.value = false
    saved()
    load()
  } catch (e) {
    formError.value = errorText(e)
  }
}

async function remove(r: Room) {
  if (!(await ask(t('rooms.confirm_delete', { name: r.name, devices: r.device_count }), { danger: true }))) return
  try {
    await api.del(`/rooms/${r.id}`)
    load()
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <div class="page-head spread">
    <div>
      <h1>{{ t('nav./rooms') }}</h1>
      <p>{{ t('rooms.subtitle') }}</p>
    </div>
    <button v-if="canWrite" @click="openEdit(null)">{{ t('rooms.new') }}</button>
  </div>
  <div v-if="error" class="alert err">{{ error }}</div>

  <div class="card table-wrap">
    <table class="stack">
      <thead>
        <tr>
          <th>{{ t('common.name') }}</th>
          <th>{{ t('rooms.building') }}</th>
          <th>{{ t('rooms.subnets') }}</th>
          <th>{{ t('rooms.devices') }}</th>
          <th>{{ t('common.description') }}</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="r in roomPage.rows" :key="r.id">
          <td :data-label="t('common.name')"><strong>{{ r.name }}</strong></td>
          <td :data-label="t('rooms.building')">{{ r.building || '–' }}</td>
          <td :data-label="t('rooms.subnets')"><div class="chips">
            <span v-for="s in r.subnets" :key="s" class="badge mono">{{ s }}</span>
          </div></td>
          <td :data-label="t('rooms.devices')">
            <RouterLink :to="{ path: '/devices', query: { room_id: r.id } }">{{ t('rooms.device_count', { count: r.device_count }) }}</RouterLink>
          </td>
          <td class="muted" :data-label="t('common.description')"><div class="clamp" :title="r.description">{{ r.description }}</div></td>
          <td class="actions">
            <div v-if="canWriteRoom(r)" class="actions">
              <button class="ghost small" @click="openEdit(r)">{{ t('common.edit') }}</button>
              <button class="danger small" @click="remove(r)">{{ t('common.delete') }}</button>
            </div>
          </td>
        </tr>
        <tr v-if="!rooms.length">
          <td colspan="6" class="empty">{{ t('rooms.empty') }}</td>
        </tr>
      </tbody>
    </table>
    <Pager v-model:offset="roomPage.offset" v-model:limit="roomPage.limit" :total="roomPage.total" />
  </div>

  <Modal v-if="open" :title="edit ? t('rooms.edit_title') : t('rooms.new_title')" :wide="useLayout" :unsaved="planEdited" @close="open = false">
    <form class="stack" @submit.prevent="save">
      <div v-if="formError" class="alert err">{{ formError }}</div>
      <div class="row">
        <div class="field">
          <label for="room-f1">{{ t('common.name') }}</label>
          <input id="room-f1" v-model="form.name" autocomplete="off" required maxlength="50" :placeholder="t('rooms.name_placeholder')" />
        </div>
        <div class="field">
          <label for="room-f2">{{ t('rooms.building') }}</label>
          <select id="room-f2" v-model="form.building_id" :required="!orgWide">
            <option v-if="orgWide" value="">{{ t('rooms.no_building') }}</option>
            <option v-else value="" disabled>{{ t('policies.choose') }}</option>
            <option v-for="b in writableBuildings" :key="b.id" :value="b.id">{{ b.name }}</option>
          </select>
        </div>
      </div>
      <div class="field">
        <label for="room-f3">{{ t('rooms.subnets_label') }}</label>
        <textarea id="room-f3"
          v-model="form.subnets"
          class="mono"
          spellcheck="false"
          autocapitalize="none"
          placeholder="10.0.12.0/24"
          style="min-height: 70px"
          :disabled="!orgWide"
        ></textarea>
        <span v-if="!orgWide" class="muted small">{{ t('rooms.subnets_unit_only') }}</span>
      </div>
      <div class="field">
        <label for="room-f4">{{ t('common.description') }}</label>
        <input id="room-f4" v-model="form.description" autocomplete="off" />
      </div>
      <div class="field">
        <label class="check"><input v-model="useLayout" type="checkbox" /> {{ t('rooms.layout.use') }}</label>
        <span class="muted small">{{ t('rooms.layout.help') }}</span>
      </div>
      <template v-if="useLayout">
        <SeatLayoutEditor v-model="layout" :devices="roomDevices" @update:model-value="planEdited = true" />
        <p v-if="!edit" class="muted small">{{ t('rooms.layout.new_room') }}</p>
      </template>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="open = false">{{ t('common.cancel') }}</button>
        <button>{{ t('common.save') }}</button>
      </div>
    </form>
  </Modal>
</template>
