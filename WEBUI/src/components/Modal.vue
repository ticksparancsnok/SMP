<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script lang="ts">
// The open dialogs, oldest first: Escape is for the last one.
const stack: symbol[] = []
</script>

<script setup lang="ts">
// A dialog. Escape and a click beside it close it, but only the topmost one when dialogs
// are stacked, and only after a confirmation when something was typed into it (a slip of
// the finger must not lose a half-filled form). Tab stays inside the dialog; when it
// closes, the focus goes back to where it was.
import { nextTick, onBeforeUnmount, onMounted, ref, useId } from 'vue'
import { t } from '../i18n'
import { ask } from '../notify'

const props = defineProps<{
  title: string
  wide?: boolean
  /** Something in it would be lost that typing can't show (a dragged seat): ask before closing. */
  unsaved?: boolean
  /** Always ask this before closing by Escape, a click beside it or the X. */
  closeQuestion?: string
}>()
const emit = defineEmits<{ close: [] }>()

const titleId = useId()
const dialog = ref<HTMLElement | null>(null)
const edited = ref(false) // something was typed or chosen in the dialog
let returnFocus: HTMLElement | null = null

const token = Symbol('modal')

async function closeUnlessEdited() {
  if ((props.closeQuestion || props.unsaved || edited.value) && !(await ask(props.closeQuestion ?? t('common.discard_changes')))) return
  emit('close')
}

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

function onKey(e: KeyboardEvent) {
  if (stack[stack.length - 1] !== token) return
  if (e.key === 'Escape') {
    e.preventDefault()
    closeUnlessEdited()
  } else if (e.key === 'Tab' && dialog.value) {
    const items = [...dialog.value.querySelectorAll<HTMLElement>(FOCUSABLE)]
    if (!items.length) {
      e.preventDefault()
      return
    }
    const first = items[0]!
    const last = items[items.length - 1]!
    const inside = dialog.value.contains(document.activeElement)
    if (e.shiftKey && (!inside || document.activeElement === first || document.activeElement === dialog.value)) {
      e.preventDefault()
      last.focus()
    } else if (!e.shiftKey && (!inside || document.activeElement === last)) {
      e.preventDefault()
      first.focus()
    }
  }
}

onMounted(async () => {
  stack.push(token)
  returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null
  window.addEventListener('keydown', onKey)
  await nextTick()
  // A field with autofocus keeps it; otherwise the dialog itself takes the focus.
  // Focused by hand: the browser's own autofocus on a freshly inserted field comes too late.
  if (dialog.value && !dialog.value.contains(document.activeElement)) {
    ;(dialog.value.querySelector<HTMLElement>('[autofocus]') ?? dialog.value).focus()
  }
})
onBeforeUnmount(() => {
  const i = stack.indexOf(token)
  if (i >= 0) stack.splice(i, 1)
  window.removeEventListener('keydown', onKey)
  if (returnFocus?.isConnected) returnFocus.focus()
})
</script>

<template>
  <Teleport to="body">
    <Transition name="dlg" appear>
      <div class="modal-backdrop" @mousedown.self="closeUnlessEdited">
        <div ref="dialog" class="modal card" :class="{ wide }" role="dialog" aria-modal="true" :aria-labelledby="titleId"
             tabindex="-1" @input="edited = true" @change="edited = true">
          <div class="spread modal-head">
            <h2 :id="titleId">{{ title }}</h2>
            <button class="ghost small" :aria-label="t('common.close')" @click="closeQuestion ? closeUnlessEdited() : emit('close')">✕</button>
          </div>
          <div class="modal-body"><slot /></div>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>
