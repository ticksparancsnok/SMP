<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { api, errorText } from '../api/client'
import { copyText } from '../clipboard'
import type { ShortLink } from '../api/types'
import DateTimeField from '../components/DateTimeField.vue'
import Pager from '../components/Pager.vue'
import { fmtDate, fromLocalInput } from '../format'
import { t } from '../i18n'
import { undoable } from '../notify'
import { usePage } from '../paging'
import { serverNow } from '../serverClock'
import { can } from '../session'

const links = shallowRef<ShortLink[]>([])
const removing = new Set<string>() // deletes that wait for their Undo: a reload meanwhile doesn't bring them back
const showAll = ref(false)
const linkPage = usePage(links, { key: 'shortlinks', resetOn: [showAll] })
const error = ref('')
const form = reactive({ target_url: '', code: '', title: '', expires_at: '' })
const formError = ref('')
const creating = ref(false)
const copied = ref('')

const shortUrl = (code: string) => `${window.location.origin}/s/${code}`
const expired = (l: ShortLink) => !!l.expires_at && Date.parse(l.expires_at) <= serverNow()

async function load() {
  try {
    const all = await api.get<ShortLink[]>('/shortlinks/links', { all: showAll.value || undefined })
    links.value = all.filter((x) => !removing.has(x.id))
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
watch(showAll, load)

async function create() {
  if (creating.value) return // a double click must not make two links
  creating.value = true
  formError.value = ''
  try {
    await api.post('/shortlinks/links', {
      target_url: form.target_url,
      code: form.code || null,
      title: form.title,
      expires_at: fromLocalInput(form.expires_at),
    })
    Object.assign(form, { target_url: '', code: '', title: '', expires_at: '' })
    load()
  } catch (e) {
    formError.value = errorText(e)
  } finally {
    creating.value = false
  }
}

async function toggle(l: ShortLink) {
  try {
    await api.patch(`/shortlinks/links/${l.id}`, { disabled: !l.disabled })
    load()
  } catch (e) {
    error.value = errorText(e)
  }
}

function remove(l: ShortLink) {
  undoable(t('common.removed', { what: `/s/${l.code}` }), {
    hide() {
      removing.add(l.id)
      links.value = links.value.filter((x) => x.id !== l.id)
    },
    restore() {
      removing.delete(l.id)
      void load()
    },
    commit: () => api.del(`/shortlinks/links/${l.id}`),
  })
}

async function copy(code: string) {
  if (!(await copyText(shortUrl(code), t('shortlinks.copy_prompt')))) return
  copied.value = code
  window.setTimeout(() => (copied.value = ''), 1500)
}
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./shortlinks') }}</h1>
    <p>{{ t('shortlinks.subtitle') }}</p>
  </div>

  <form class="card row" @submit.prevent="create">
    <div v-if="formError" class="alert err" style="flex-basis: 100%">{{ formError }}</div>
    <div class="field" style="flex: 3 1 280px">
      <label for="sl-f1">{{ t('shortlinks.target_url') }}</label>
      <input id="sl-f1" v-model="form.target_url" type="url" required autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="https://…" />
    </div>
    <div class="field">
      <label for="sl-f2">{{ t('shortlinks.code') }}</label>
      <input id="sl-f2" v-model="form.code" class="mono" autocapitalize="off" autocorrect="off" spellcheck="false" pattern="[A-Za-z0-9_\-]{3,64}" :placeholder="t('shortlinks.code_placeholder')" />
    </div>
    <div class="field">
      <label for="sl-f3">{{ t('shortlinks.title_field') }}</label>
      <input id="sl-f3" v-model="form.title" />
    </div>
    <div class="field">
      <label for="sl-f4">{{ t('common.expires') }}</label>
      <DateTimeField id="sl-f4" v-model="form.expires_at" type="datetime-local" />
    </div>
    <button :disabled="creating">{{ t('shortlinks.create') }}</button>
  </form>

  <div class="toolbar">
    <label v-if="can('shortlinks.links.manage_all')" class="check">
      <input v-model="showAll" type="checkbox" /> {{ t('shortlinks.show_all') }}
    </label>
  </div>
  <div v-if="error" class="alert err">{{ error }}</div>

  <div class="card table-wrap">
    <table class="stack">
      <thead>
        <tr>
          <th>{{ t('shortlinks.short_link') }}</th>
          <th>{{ t('shortlinks.target') }}</th>
          <th>{{ t('shortlinks.clicks') }}</th>
          <th>{{ t('common.expires') }}</th>
          <th>{{ t('common.status') }}</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="l in linkPage.rows" :key="l.id">
          <td :data-label="t('shortlinks.short_link')">
            <a :href="shortUrl(l.code)" target="_blank" class="mono nowrap">/s/{{ l.code }}</a>
            <br v-if="l.title" /><span class="muted small">{{ l.title }}</span>
          </td>
          <td class="mono small" style="max-width: 360px; overflow-wrap: anywhere" :data-label="t('shortlinks.target')">{{ l.target_url }}</td>
          <td :data-label="t('shortlinks.clicks')">{{ l.clicks }}</td>
          <td class="small nowrap" :data-label="t('common.expires')">{{ fmtDate(l.expires_at) }}</td>
          <td :data-label="t('common.status')">
            <span v-if="l.disabled" class="badge closed">{{ t('shortlinks.disabled') }}</span>
            <span v-else-if="expired(l)" class="badge warning">{{ t('shortlinks.expired') }}</span>
            <span v-else class="badge ok">{{ t('common.active') }}</span>
          </td>
          <td class="actions">
            <div class="actions">
              <button class="ghost small" @click="copy(l.code)">{{ copied === l.code ? t('common.copied') : t('common.copy') }}</button>
              <button class="ghost small" @click="toggle(l)">{{ l.disabled ? t('shortlinks.enable') : t('shortlinks.disable') }}</button>
              <button class="danger small" @click="remove(l)">{{ t('common.delete') }}</button>
            </div>
          </td>
        </tr>
        <tr v-if="!links.length">
          <td colspan="6" class="empty">{{ t('shortlinks.empty') }}</td>
        </tr>
      </tbody>
    </table>
    <Pager v-model:offset="linkPage.offset" v-model:limit="linkPage.limit" :total="linkPage.total" />
  </div>
</template>
