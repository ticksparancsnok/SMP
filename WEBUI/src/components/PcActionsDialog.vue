<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Confirmation for shutting down, restarting or signing out the chosen PCs, or opening a
// link on them. The PCs may be in several rooms: one request per room. Shown with v-if by
// the parent (like the lock dialog); on success it emits `done` (the summed answer) and
// `close`, and the parent shows the summary.
import { computed, ref } from 'vue'
import { api, errorText } from '../api/client'
import type { ScreenDevice } from '../api/types'
import type { components } from '../api/schema'
import Modal from './Modal.vue'
import { t, type MessageKey, type Params } from '../i18n'

export type ActionKind = 'shutdown' | 'reboot' | 'logoff' | 'open_url'
export type ActionOut = components['schemas']['ActionOut']
type Browser = components['schemas']['ActionIn']['browser']

const props = defineProps<{ kind: ActionKind; targets: { roomId: string; device: ScreenDevice }[] }>()
const emit = defineEmits<{ close: []; done: [result: ActionOut] }>()

const a = (key: string, params?: Params) => t(`classroom.actions.${key}` as MessageKey, params)

const SHOWN_USERS = 10
const BROWSERS: Browser[] = ['default', 'edge', 'chrome', 'firefox']

const flag = { shutdown: 'can_power', reboot: 'can_power', logoff: 'can_logoff', open_url: 'can_open_url' } as const
// PCs whose agent can't do this are left out of the request.
const able = computed(() => props.targets.filter((x) => x.device[flag[props.kind]]))
const unable = computed(() => props.targets.length - able.value.length)
const users = computed(() => [...new Set(able.value.map((x) => x.device.user?.trim()).filter((u): u is string => !!u))])
const usersCount = computed(() => able.value.filter((x) => x.device.user?.trim()).length)
const userList = computed(() => {
  const shown = users.value.slice(0, SHOWN_USERS).join(', ')
  const more = users.value.length - SHOWN_USERS
  return more > 0 ? `${shown} ${t('common.more', { count: more })}` : shown
})
const destructive = computed(() => props.kind !== 'open_url')

const url = ref('')
const browser = ref<Browser>('default')
const urlOk = computed(() => {
  try {
    return ['http:', 'https:'].includes(new URL(url.value.trim()).protocol)
  } catch {
    return false
  }
})

const canSend = computed(() => able.value.length > 0 && (props.kind !== 'open_url' || urlOk.value))

const busy = ref(false)
const error = ref('')
// Rooms already answered: after a failure in a later room, a retry must not send to these again.
const total: ActionOut = { sent: 0, offline: 0, unsupported: 0, skipped: 0, already_on: 0, no_relay: 0 }
const finished = new Set<string>()

async function confirm() {
  if (!canSend.value || busy.value) return
  busy.value = true
  error.value = ''
  try {
    const byRoom = new Map<string, string[]>()
    for (const x of able.value) byRoom.set(x.roomId, [...(byRoom.get(x.roomId) ?? []), x.device.id])
    for (const [roomId, ids] of byRoom) {
      if (finished.has(roomId)) continue
      const body: Record<string, unknown> = { kind: props.kind, device_ids: ids }
      if (props.kind === 'open_url') Object.assign(body, { url: url.value.trim(), browser: browser.value })
      const out = await api.post<ActionOut>(`/classroom/rooms/${roomId}/actions`, body)
      finished.add(roomId)
      for (const k of ['sent', 'offline', 'unsupported', 'skipped', 'already_on', 'no_relay'] as const) total[k] += out[k] ?? 0
    }
    emit('done', { ...total })
    emit('close')
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}

defineExpose({ able, unable, users, urlOk, canSend, confirm, url, browser, error })
</script>

<template>
  <Modal :title="`${a(`title_${kind}`)} (${a('count', { count: able.length })})`" @close="emit('close')">
    <form class="stack" @submit.prevent="confirm">
      <div v-if="error" class="alert err">{{ error }}</div>
      <div v-if="destructive && usersCount" class="alert warn">
        {{ a('users', { count: usersCount, names: userList }) }}
      </div>
      <p v-else-if="destructive" style="margin: 0">{{ a(`confirm_${kind}`, { count: able.length }) }}</p>
      <template v-if="kind === 'open_url'">
        <div class="field">
          <label for="pc-action-url">{{ a('url') }}</label>
          <input id="pc-action-url" v-model="url" type="url" required class="mono" placeholder="https://"
                 autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" autofocus
                 :aria-invalid="!!url.trim() && !urlOk" aria-describedby="pc-action-url-err" />
          <span v-if="url.trim() && !urlOk" id="pc-action-url-err" class="small" role="alert"
                style="color: var(--danger)">{{ a('url_invalid') }}</span>
        </div>
        <div class="field">
          <label for="pc-action-browser">{{ a('browser') }}</label>
          <select id="pc-action-browser" v-model="browser">
            <option v-for="b in BROWSERS" :key="b" :value="b">{{ a(`browser_${b}`) }}</option>
          </select>
        </div>
      </template>
      <p v-if="unable" class="muted small" style="margin: 0">{{ a('unsupported', { count: unable }) }}</p>
      <div class="actions">
        <button type="button" class="ghost" @click="emit('close')">{{ t('common.cancel') }}</button>
        <button :class="{ danger: destructive }" :disabled="!canSend || busy">{{ a(`do_${kind}`) }}</button>
      </div>
    </form>
  </Modal>
</template>
