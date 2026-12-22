<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// A seat grid editor (the room dialog's "Prebuilt layout"): rows x cols cells, the PCs of the room to place.
// A PC is placed by dragging it onto a cell, or by tapping it and then the cell (phones have no drag and drop).
import { computed, ref } from 'vue'
import type { Room } from '../api/types'
import { t } from '../i18n'

type Layout = NonNullable<Room['layout']>

const props = defineProps<{ modelValue: Layout; devices: { id: string; hostname: string }[] }>()
const emit = defineEmits<{ 'update:modelValue': [Layout] }>()

const MAX = 20
const picked = ref<string | null>(null) // tapped PC, waiting for a cell
const dragging = ref<string | null>(null)

const sorted = computed(() =>
  [...props.devices].sort((a, b) => a.hostname.localeCompare(b.hostname, undefined, { numeric: true, sensitivity: 'base' })),
)
const positions = computed(() => props.modelValue.positions)
const unplaced = computed(() => sorted.value.filter((d) => !(d.id in positions.value)))
const nameOf = (id: string) => props.devices.find((d) => d.id === id)?.hostname ?? id

function cellDevice(r: number, c: number) {
  const id = Object.keys(positions.value).find((k) => positions.value[k]![0] === r && positions.value[k]![1] === c)
  return id && props.devices.some((d) => d.id === id) ? id : undefined
}

function update(patch: Partial<Layout>) {
  emit('update:modelValue', { ...props.modelValue, ...patch })
}

function size(key: 'rows' | 'cols', raw: string) {
  const n = Math.min(MAX, Math.max(1, Math.trunc(Number(raw)) || 1))
  const next = { ...props.modelValue, [key]: n }
  // shrinking drops the PCs that fall outside
  next.positions = Object.fromEntries(Object.entries(next.positions).filter(([, [r, c]]) => r < next.rows && c < next.cols))
  emit('update:modelValue', next)
}

function place(id: string, r: number, c: number) {
  const next = { ...positions.value }
  const occupant = cellDevice(r, c)
  if (occupant && occupant !== id) delete next[occupant]
  next[id] = [r, c]
  update({ positions: next })
}

function unplace(id: string) {
  const { [id]: _gone, ...rest } = positions.value
  update({ positions: rest })
}

function pick(id: string) {
  picked.value = picked.value === id ? null : id
}

function tapCell(r: number, c: number) {
  if (picked.value) {
    place(picked.value, r, c)
    picked.value = null
  } else {
    const id = cellDevice(r, c)
    if (id) picked.value = id // tap a placed PC to move it
  }
}

function onDrop(r: number | null, c: number | null) {
  const id = dragging.value
  dragging.value = null
  if (!id) return
  if (r === null || c === null) unplace(id)
  else place(id, r, c)
}

function autoFill() {
  // every unplaced PC into the free cells, row by row, in hostname order
  const next = { ...positions.value }
  const taken = new Set(Object.values(next).map(([r, c]) => `${r},${c}`))
  let i = 0
  for (const d of unplaced.value) {
    while (i < props.modelValue.rows * props.modelValue.cols && taken.has(`${Math.floor(i / props.modelValue.cols)},${i % props.modelValue.cols}`)) i++
    if (i >= props.modelValue.rows * props.modelValue.cols) break
    next[d.id] = [Math.floor(i / props.modelValue.cols), i % props.modelValue.cols]
    i++
  }
  update({ positions: next })
}
</script>

<template>
  <div class="seat-editor">
    <div class="row">
      <div class="field">
        <label for="seat-rows">{{ t('classroom.rows') }}</label>
        <input id="seat-rows" type="number" min="1" :max="MAX" :value="modelValue.rows" @change="size('rows', ($event.target as HTMLInputElement).value)" />
      </div>
      <div class="field">
        <label for="seat-cols">{{ t('classroom.cols') }}</label>
        <input id="seat-cols" type="number" min="1" :max="MAX" :value="modelValue.cols" @change="size('cols', ($event.target as HTMLInputElement).value)" />
      </div>
    </div>
    <p class="muted small">{{ t('rooms.layout.hint') }}</p>

    <div class="plan" :style="{ gridTemplateColumns: `repeat(${modelValue.cols}, minmax(48px, 1fr))` }">
      <template v-for="r in modelValue.rows" :key="r">
        <div v-for="c in modelValue.cols" :key="`${r}-${c}`" class="cell" :data-cell="`${r - 1},${c - 1}`"
             :class="{ target: picked && !cellDevice(r - 1, c - 1) }" tabindex="0" role="button"
             :aria-label="cellDevice(r - 1, c - 1) ? undefined : t('rooms.layout.cell', { row: r, col: c })"
             @dragover.prevent @drop="onDrop(r - 1, c - 1)" @click="tapCell(r - 1, c - 1)"
             @keydown.enter.self.prevent="tapCell(r - 1, c - 1)" @keydown.space.self.prevent="tapCell(r - 1, c - 1)">
          <template v-if="cellDevice(r - 1, c - 1)">
            <span class="pc mono" :class="{ picked: picked === cellDevice(r - 1, c - 1) }" draggable="true"
                  :title="nameOf(cellDevice(r - 1, c - 1)!)" @dragstart="dragging = cellDevice(r - 1, c - 1)!">
              {{ nameOf(cellDevice(r - 1, c - 1)!) }}
            </span>
            <button type="button" class="ghost small x" :aria-label="t('classroom.unplace')"
                    @click.stop="unplace(cellDevice(r - 1, c - 1)!)">✕</button>
          </template>
        </div>
      </template>
    </div>

    <div class="pool" @dragover.prevent @drop="onDrop(null, null)">
      <div class="spread">
        <strong class="small">{{ t('classroom.unplaced') }}</strong>
        <button type="button" class="ghost small fill" :disabled="!unplaced.length" @click="autoFill">{{ t('classroom.auto_fill') }}</button>
      </div>
      <p v-if="!devices.length" class="muted small">{{ t('rooms.layout.no_devices') }}</p>
      <div class="chips">
        <button v-for="d in unplaced" :key="d.id" type="button" class="ghost small mono pc" :class="{ picked: picked === d.id }" :aria-pressed="picked === d.id"
                draggable="true" @dragstart="dragging = d.id" @click="pick(d.id)">{{ d.hostname }}</button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.seat-editor {
  display: grid;
  gap: 10px;
}
.row .field {
  max-width: 120px;
}
.plan {
  display: grid;
  gap: 6px;
  padding: 8px 14px 4px 8px; /* room for the corner badges and their hit areas */
  overflow-x: auto; /* a wide plan scrolls inside its own box, not the page */
}
.cell {
  position: relative;
  min-width: 0;
  min-height: 44px;
  display: grid;
  place-items: center;
  padding: 2px;
  border: 1px dashed var(--border);
  border-radius: var(--radius);
}
.cell.target {
  border-color: var(--accent);
}
.pc {
  font-size: 12px;
  cursor: grab;
}
.cell > .pc {
  width: 100%;
  padding: 2px 3px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--bg-card);
  font-size: 11px;
  line-height: 1.15;
  text-align: center;
  overflow-wrap: anywhere; /* the name wraps on its own line(s), never overlaps the neighbour */
}
.pc.picked {
  outline: 2px solid var(--accent);
}
/* corner badge: small to look at, 44 px to hit (the ::after reaches past the cell) */
.x {
  position: absolute;
  top: -7px;
  right: -4px;
  width: 20px;
  height: 20px;
  min-width: 0;
  min-height: 0;
  padding: 0;
  display: grid;
  place-items: center;
  border-radius: 50%;
  background: var(--bg-card);
  border: 1px solid var(--border);
  font-size: 10px;
  line-height: 1;
}
.x::after {
  content: '';
  position: absolute;
  inset: -12px -8px -12px -12px; /* stays inside the plan's padding: no sideways scroll */
}
.pool {
  display: grid;
  gap: 6px;
  padding: 8px;
  border: 1px dashed var(--border);
  border-radius: var(--radius);
}
.chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
</style>
