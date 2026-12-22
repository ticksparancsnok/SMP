<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// The toast stack and the confirm question of notify.ts. Mounted once, in App.vue.
import { onBeforeUnmount, onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { t } from '../i18n'
import { flushUndo, question, toasts } from '../notify'
import Modal from './Modal.vue'

// A pending delete is sent when the page is left (a route change, closing the tab).
const router = useRouter()
let offGuard = () => {}
onMounted(() => {
  offGuard = router.beforeEach(() => void flushUndo())
  window.addEventListener('pagehide', flushUndo)
})
onBeforeUnmount(() => {
  offGuard()
  window.removeEventListener('pagehide', flushUndo)
})
</script>

<template>
  <div class="notices">
    <div v-for="n in toasts" :key="n.id" class="notice" :class="{ error: n.error }" :role="n.error ? 'alert' : 'status'">
      <span>{{ n.text }}</span>
      <button v-if="n.undo" class="ghost small" @click="n.undo">{{ t('common.undo') }}</button>
    </div>
  </div>
  <Modal v-if="question.current" :title="t('common.please_confirm')" @close="question.current?.answer(false)">
    <p>{{ question.current.text }}</p>
    <div class="modal-foot">
      <button class="ghost" @click="question.current.answer(false)">{{ t('common.cancel') }}</button>
      <button :class="{ danger: question.current.danger }" @click="question.current.answer(true)">{{ question.current.ok }}</button>
    </div>
  </Modal>
</template>
