<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// New one-time passwords of several people: a table on screen, and for printing a sheet of cut-out slips.
import Modal from './Modal.vue'
import { fmtDate } from '../format'
import { t } from '../i18n'

defineProps<{
  rows: { name: string; username: string; otp: string; until: string | null }[]
  failed: { name: string; error: string }[]
  warnings?: string[]
}>()
defineEmits<{ close: [] }>()
const print = () => window.print()
</script>

<template>
  <Modal wide :title="t('otp.sheet_title')" :close-question="rows.length ? t('otp.sheet_close') : undefined" @close="$emit('close')">
    <div class="stack">
      <div v-if="failed.length" class="alert err">
        {{ t('common.bulk_failed', { count: failed.length }) }}
        <ul style="margin: 4px 0 0; padding-left: 20px">
          <li v-for="(f, i) in failed" :key="i">{{ f.name }}: {{ f.error }}</li>
        </ul>
      </div>
      <div v-for="(w, i) in warnings" :key="i" class="alert warn">{{ w }}</div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{{ t('common.name') }}</th>
              <th>{{ t('common.username') }}</th>
              <th>{{ t('otp.sheet_title') }}</th>
              <th>{{ t('common.expires') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(r, i) in rows" :key="i">
              <td>{{ r.name }}</td>
              <td class="mono">{{ r.username }}</td>
              <td class="mono">{{ r.otp }}</td>
              <td class="nowrap">{{ fmtDate(r.until) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="modal-foot">
        <button v-if="rows.length" class="ghost" @click="print">{{ t('otp.sheet_print') }}</button>
        <button @click="$emit('close')">{{ t('common.done') }}</button>
      </div>
    </div>
  </Modal>
  <Teleport to="body">
    <div class="otp-print" aria-hidden="true">
      <div v-for="(r, i) in rows" :key="i" class="otp-slip">
        <strong>{{ r.name }}</strong>
        <span class="otp-user">{{ r.username }}</span>
        <span class="otp-code">{{ r.otp }}</span>
        <span class="otp-until">{{ t('otp.valid_until', { until: fmtDate(r.until) }) }}</span>
        <span class="otp-hint">{{ t('otp.sheet_hint') }}</span>
      </div>
    </div>
  </Teleport>
</template>

<style>
/* Unscoped: the sheet lives in <body> (Teleport) and is the only thing printed. Only while it is there (:has): these
   styles stay loaded, and the other pages must print too. */
.otp-print {
  display: none;
}
@media print {
  body:has(> .otp-print) > :not(.otp-print) {
    display: none !important;
  }
  .otp-print {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: 8px;
    color: #000;
    background: #fff;
  }
  .otp-slip {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 10px 12px;
    border: 1px dashed #000;
    break-inside: avoid;
    font-size: 13px;
  }
  .otp-user {
    font-family: monospace;
  }
  .otp-code {
    font-family: monospace;
    font-size: 22px;
    letter-spacing: 0.06em;
  }
  .otp-hint {
    font-size: 11px;
  }
}
</style>
