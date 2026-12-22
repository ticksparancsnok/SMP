<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// The values of a registry policy: one row per HKLM value. v-model is the policy data {items}.
import { useId } from 'vue'
import { t } from '../i18n'

export interface RegistryItem {
  key: string
  name: string
  type: 'string' | 'dword'
  data: string | number
}
const uid = useId()
const model = defineModel<{ items?: RegistryItem[] }>({ required: true })
const items = () => model.value.items ?? []
const setItems = (next: RegistryItem[]) => (model.value = { ...model.value, items: next })
const update = (i: number, patch: Partial<RegistryItem>) => setItems(items().map((it, j) => (j === i ? { ...it, ...patch } : it)))
/** Keep what can be kept when the type changes: a number as text, a numeric text as a number. */
const setType = (i: number, type: RegistryItem['type']) => {
  const data = items()[i]!.data
  update(i, { type, data: type === 'string' ? String(data) : Number.isInteger(Number(data)) && data !== '' ? Number(data) : 0 })
}
const setData = (i: number, e: Event) => {
  const el = e.target as HTMLInputElement
  update(i, { data: items()[i]!.type === 'dword' ? (el.value === '' ? '' : Number(el.value)) : el.value })
}
const add = () => setItems([...items(), { key: '', name: '', type: 'string', data: '' }])
const remove = (i: number) => setItems(items().filter((_, j) => j !== i))
</script>

<template>
  <div class="stack">
    <span v-if="!items().length" class="muted small">{{ t('policies.registry.empty') }}</span>
    <div v-for="(it, i) in items()" :key="i" class="row" style="align-items: flex-end">
      <div class="field">
        <label :for="`${uid}-k${i}`">{{ t('policies.registry.key') }}</label>
        <input :id="`${uid}-k${i}`" :value="it.key" class="mono" maxlength="512" placeholder="SOFTWARE\Policies\..." @input="update(i, { key: ($event.target as HTMLInputElement).value })" />
      </div>
      <div class="field">
        <label :for="`${uid}-n${i}`">{{ t('policies.registry.name') }}</label>
        <input :id="`${uid}-n${i}`" :value="it.name" class="mono" maxlength="255" @input="update(i, { name: ($event.target as HTMLInputElement).value })" />
      </div>
      <div class="field">
        <label :for="`${uid}-t${i}`">{{ t('policies.registry.type') }}</label>
        <select :id="`${uid}-t${i}`" :value="it.type" @change="setType(i, ($event.target as HTMLSelectElement).value as RegistryItem['type'])">
          <option value="string">{{ t('policies.registry.type_string') }}</option>
          <option value="dword">{{ t('policies.registry.type_dword') }}</option>
        </select>
      </div>
      <div class="field">
        <label :for="`${uid}-d${i}`">{{ t('policies.registry.data') }}</label>
        <input
          v-if="it.type === 'dword'"
          :id="`${uid}-d${i}`"
          :value="it.data"
          type="number"
          min="0"
          max="4294967295"
          step="1"
          @input="setData(i, $event)"
        />
        <input v-else :id="`${uid}-d${i}`" :value="it.data" maxlength="2047" @input="setData(i, $event)" />
      </div>
      <button type="button" class="danger small" @click="remove(i)">{{ t('policies.registry.remove') }}</button>
    </div>
    <div><button type="button" class="ghost small" @click="add">{{ t('policies.registry.add') }}</button></div>
  </div>
</template>
