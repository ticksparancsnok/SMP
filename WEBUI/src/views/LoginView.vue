<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, errorText } from '../api/client'
import LangSwitch from '../components/LangSwitch.vue'
import ThemeSwitch from '../components/ThemeSwitch.vue'
import LegalNotice from '../components/LegalNotice.vue'
import PasswordInput from '../components/PasswordInput.vue'
import { t } from '../i18n'
import { loadSession } from '../session'

const route = useRoute()
const router = useRouter()
const form = reactive({ username: '', password: '' })
const error = ref('')
const busy = ref(false)

async function submit() {
  busy.value = true
  error.value = ''
  try {
    // A phone's keyboard may add a space after the name: the server ignores case and surrounding spaces too
    await api.post('/auth/login', { ...form, username: form.username.trim() })
    await loadSession()
    const next = typeof route.query.next === 'string' && route.query.next.startsWith('/') ? route.query.next : '/'
    router.replace(next)
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="auth">
    <form class="card stack" @submit.prevent="submit">
      <!-- own row: the subtitle wraps differently per language and would move it -->
      <div class="auth-lang"><ThemeSwitch /><LangSwitch /></div>
      <div>
        <h1>SMP</h1>
        <p class="muted" style="margin: 0">{{ t('login.subtitle') }}</p>
      </div>
      <div v-if="error" class="alert err">{{ error }}</div>
      <div class="field">
        <label for="u">{{ t('common.username') }}</label>
        <input
          id="u"
          v-model="form.username"
          autocomplete="username"
          autocapitalize="none"
          autocorrect="off"
          spellcheck="false"
          required
          autofocus
        />
      </div>
      <div class="field">
        <label for="p">{{ t('common.password') }}</label>
        <PasswordInput id="p" v-model="form.password" autocomplete="current-password" required />
      </div>
      <button :disabled="busy">{{ busy ? t('login.submitting') : t('login.submit') }}</button>
      <LegalNotice />
    </form>
  </div>
</template>
