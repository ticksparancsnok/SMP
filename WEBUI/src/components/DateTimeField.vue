<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Replaces <input type="date|time|datetime-local">: the same v-model strings (YYYY-MM-DD, HH:MM,
// YYYY-MM-DDTHH:MM), but typed and shown in the account's date/time choice (`clock`), whatever the browser's locale.
// id, required, aria-label and the other attributes go to the first text input.
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { clock, fmtClock, fmtDay, parseClock, parseDay } from '../format'
import { t } from '../i18n'

defineOptions({ inheritAttrs: false })
const props = defineProps<{
  modelValue: string
  type: 'date' | 'time' | 'datetime-local'
  /** Earliest day, 'YYYY-MM-DD' (the day part of the value for datetime-local). */
  min?: string
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const hasDay = props.type !== 'time'
const hasTime = props.type !== 'date'
const dayEl = ref<HTMLInputElement | null>(null)
const timeEl = ref<HTMLInputElement | null>(null)
const dayText = ref('')
const timeText = ref('')

const dayPlaceholder = computed(() => ({ ymd: 'YYYY-MM-DD', dmy: 'DD.MM.YYYY', mdy: 'MM/DD/YYYY' })[clock.date])
const timePlaceholder = computed(() => (clock.time === '24h' ? 'HH:MM' : 'hh:MM AM'))
// Not in a Vue ref: showPicker is missing in older browsers, and then the calendar button is not drawn.
const canPick = hasDay && typeof HTMLInputElement !== 'undefined' && 'showPicker' in HTMLInputElement.prototype

const split = (v: string): [string, string] => (props.type === 'datetime-local' ? [v.slice(0, 10), v.slice(11, 16)] : props.type === 'date' ? [v, ''] : ['', v])
/** The model value the two texts stand for ('' when empty or not valid). */
function compose(): string {
  const day = hasDay ? parseDay(dayText.value) : ''
  const time = hasTime ? parseClock(timeText.value) : ''
  if ((hasDay && !day) || (hasTime && !time)) return ''
  return props.type === 'datetime-local' ? `${day}T${time}` : props.type === 'date' ? day! : time!
}
function show(v: string) {
  const [day, time] = split(v)
  dayText.value = day ? fmtDay(day) : ''
  timeText.value = time ? fmtClock(time) : ''
}

function validate() {
  const day = dayText.value.trim()
  const time = timeText.value.trim()
  const both = hasDay && hasTime
  const badDay = hasDay && (day ? !parseDay(day) : both && !!time)
  const badTime = hasTime && (time ? !parseClock(time) : both && !!day)
  const tooEarly = hasDay && !badDay && !!day && !!props.min && parseDay(day)! < props.min.slice(0, 10)
  dayEl.value?.setCustomValidity(badDay || tooEarly ? t('datetime.invalid_date') : '')
  timeEl.value?.setCustomValidity(badTime ? t('datetime.invalid_time') : '')
}

function commit() {
  validate()
  const v = compose()
  if (v) show(v) // as understood: 2:00 becomes 02:00 AM
  if (v !== props.modelValue) emit('update:modelValue', v)
}
// Show what the model holds, unless the typed texts already stand for it (a half-typed entry stays).
watch(() => props.modelValue, (v) => {
  if (compose() !== v) show(v)
  nextTick(validate)
})
watch(() => props.min, () => nextTick(validate))
// A changed choice rewrites the texts in the new format.
watch(clock, () => {
  show(props.modelValue)
  nextTick(validate)
})
show(props.modelValue)
onMounted(validate)

// The hidden native input only picks a day; the shown text stays ours.
const nativeEl = ref<HTMLInputElement | null>(null)
const nativeDay = computed(() => parseDay(dayText.value) ?? '')
function picked(e: Event) {
  const v = (e.target as HTMLInputElement).value
  if (!v) return
  dayText.value = fmtDay(v)
  commit()
}
</script>

<template>
  <span class="dt-field">
    <input
      v-if="hasDay"
      ref="dayEl"
      v-model="dayText"
      v-bind="$attrs"
      type="text"
      class="dt-day"
      autocomplete="off"
      :placeholder="dayPlaceholder"
      @change="commit"
    />
    <input
      v-if="hasTime"
      ref="timeEl"
      v-model="timeText"
      v-bind="hasDay ? { 'aria-label': ($attrs['aria-label'] as string | undefined) ?? t('datetime.time') } : $attrs"
      type="text"
      class="dt-time"
      autocomplete="off"
      :placeholder="timePlaceholder"
      @change="commit"
    />
    <template v-if="canPick">
      <button type="button" class="dt-pick" :aria-label="t('datetime.pick_date')" :title="t('datetime.pick_date')" @click="nativeEl?.showPicker()">
        <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true">
          <path d="M2.5 3.5h11v10h-11zM2.5 6.5h11M5.5 2v3M10.5 2v3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" />
        </svg>
      </button>
      <input ref="nativeEl" type="date" class="dt-native" tabindex="-1" aria-hidden="true" :value="nativeDay" :min="min?.slice(0, 10)" @change="picked" />
    </template>
  </span>
</template>

<style scoped>
.dt-field {
  position: relative;
  display: inline-flex;
  flex-wrap: wrap; /* a narrow column puts the time under the date */
  max-width: 100%;
  align-items: center;
  gap: 0.4rem;
}
.dt-day {
  width: 9.5rem;
}
.dt-time {
  width: 6.5rem;
}
.dt-pick {
  display: inline-flex;
  padding: 0.35rem;
}
/* Clipped, not display:none: showPicker() needs a rendered input. */
.dt-native {
  position: absolute;
  left: 0;
  bottom: 0;
  width: 1px;
  height: 1px;
  padding: 0;
  border: 0;
  opacity: 0;
  clip-path: inset(50%);
  pointer-events: none;
}
</style>
