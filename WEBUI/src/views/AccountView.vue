<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { reactive, ref } from 'vue'
import { api, errorText } from '../api/client'
import { passwordRules, roleLabel } from '../format'
import { t } from '../i18n'
import { session } from '../session'

const pw = reactive({ current: '', next: '', again: '' })
const msg = ref<{ ok: boolean; text: string } | null>(null)
const busy = ref(false)

async function changePassword() {
  msg.value = null
  if (pw.next !== pw.again) {
    msg.value = { ok: false, text: t('password.mismatch') }
    return
  }
  busy.value = true
  try {
    await api.post('/auth/password', { current_password: pw.current, new_password: pw.next })
    msg.value = { ok: true, text: t('account.changed') }
    pw.current = pw.next = pw.again = ''
  } catch (e) {
    msg.value = { ok: false, text: errorText(e) }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./account') }}</h1>
  </div>
  <div v-if="session.me" class="grid">
    <div class="card">
      <h2>{{ t('account.details') }}</h2>
      <table>
        <tbody>
          <tr><th>{{ t('common.username') }}</th><td>{{ session.me.username }}</td></tr>
          <tr><th>{{ t('common.name') }}</th><td>{{ session.me.display_name }}</td></tr>
          <tr><th>{{ t('account.school') }}</th><td>{{ session.me.org_name }}</td></tr>
          <tr>
            <th>{{ t('common.roles') }}</th>
            <td><div class="chips">
              <span v-for="(r, i) in session.me.roles" :key="i" class="badge info">
                {{ roleLabel(r.role) }}{{ r.scope_name ? ` – ${r.scope_name}` : '' }}
              </span>
            </div></td>
          </tr>
        </tbody>
      </table>
      <details style="margin-top: 12px">
        <summary>{{ t('common.permissions') }} ({{ session.me.permissions.length }})</summary>
        <div class="chips" style="margin-top: 8px">
          <span v-for="p in session.me.permissions" :key="p" class="badge mono">{{ p }}</span>
        </div>
      </details>
    </div>

    <form class="card stack" @submit.prevent="changePassword">
      <h2>{{ t('account.change_password') }}</h2>
      <div v-if="msg" class="alert" :class="msg.ok ? 'ok' : 'err'">{{ msg.text }}</div>
      <div class="field">
        <label for="acc-f1">{{ t('account.current_password') }}</label>
        <input id="acc-f1" v-model="pw.current" type="password" autocomplete="current-password" required />
      </div>
      <div class="field">
        <label for="acc-f2">{{ t('pwchange.new') }}</label>
        <input id="acc-f2" v-model="pw.next" type="password" autocomplete="new-password" minlength="8" required />
        <span class="muted small">{{ passwordRules() }}</span>
      </div>
      <div class="field">
        <label for="acc-f3">{{ t('pwchange.again') }}</label>
        <input id="acc-f3" v-model="pw.again" type="password" autocomplete="new-password" minlength="8" required />
      </div>
      <button :disabled="busy">{{ t('common.save') }}</button>
    </form>
  </div>
</template>
