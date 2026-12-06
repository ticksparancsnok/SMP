<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script lang="ts">
import { ref, watch, type Ref } from 'vue'

// Which columns of a table are shown, remembered per table in this browser.
// Usage: const cols = savedColumns('smp.cols.devices', ['name', 'room', 'status'])
//        <th v-if="cols.includes('os')">  +  <ColumnPicker v-model="cols" :columns="[...]" />
export function savedColumns(storageKey: string, defaults: string[]): Ref<string[]> {
  let start = defaults
  try {
    const v = JSON.parse(localStorage.getItem(storageKey) ?? 'null')
    if (Array.isArray(v) && v.every((x) => typeof x === 'string')) start = v
  } catch {
    // private mode or a broken value: use the defaults
  }
  const cols = ref<string[]>(start)
  watch(cols, (v) => {
    try {
      localStorage.setItem(storageKey, JSON.stringify(v))
    } catch {
      // not saved; the choice still applies until the page is left
    }
  })
  return cols
}
</script>

<script setup lang="ts">
import { t } from '../i18n'

defineProps<{ columns: { key: string; label: string }[] }>()
const visible = defineModel<string[]>({ required: true })

function toggle(key: string, on: boolean) {
  visible.value = on ? [...visible.value, key] : visible.value.filter((k) => k !== key)
}
</script>

<template>
  <details class="menu">
    <summary class="button ghost">{{ t('common.columns') }}</summary>
    <div class="menu-items card column-picker">
      <label v-for="c in columns" :key="c.key" class="check">
        <input type="checkbox" :checked="visible.includes(c.key)" @change="toggle(c.key, ($event.target as HTMLInputElement).checked)" />
        {{ c.label }}
      </label>
    </div>
  </details>
</template>

<style scoped>
.column-picker {
  min-width: 200px;
  padding: 10px 12px;
  gap: 8px;
}
</style>
