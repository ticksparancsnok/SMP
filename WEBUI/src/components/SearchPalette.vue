<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// Ctrl+K: one box to find a person, PC, room or policy. Only what the list endpoints
// return to this person is shown; a result opens the page that lists it, filtered.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { api } from '../api/client'
import type { Device, Page, Policy, Room, User } from '../api/types'
import { t } from '../i18n'
import { canAnywhere } from '../session'
import Modal from './Modal.vue'

interface Hit {
  key: string
  label: string
  to: { path: string; query: Record<string, string> }
}
interface Group {
  title: string
  hits: Hit[]
}

const router = useRouter()
const open = ref(false)
const q = ref('')
const users = ref<User[]>([])
const devices = ref<Device[]>([])
const rooms = ref<Room[]>([])
const policies = ref<Policy[]>([])
const active = ref(0)
const LIMIT = 5

const ready = computed(() => q.value.trim().length >= 2)
const has = <T extends { name: string }>(list: T[], needle: string): T[] => list.filter((x) => x.name.toLowerCase().includes(needle)).slice(0, LIMIT)

const groups = computed<Group[]>(() => {
  if (!ready.value) return []
  const needle = q.value.trim().toLowerCase()
  const all: Group[] = [
    {
      title: t('nav./users'),
      hits: users.value.map((u) => ({ key: `u${u.id}`, label: u.display_name || u.username, to: { path: '/users', query: { q: u.username } } })),
    },
    {
      title: t('nav./devices'),
      hits: devices.value.map((d) => ({ key: `d${d.id}`, label: d.hostname, to: { path: '/devices', query: { q: d.hostname } } })),
    },
    {
      title: t('nav./rooms'),
      hits: has(rooms.value, needle).map((r) => ({ key: `r${r.id}`, label: r.name, to: { path: '/devices', query: { room_id: r.id } } })),
    },
    {
      title: t('nav./policies'),
      hits: has(policies.value, needle).map((p) => ({ key: `p${p.id}`, label: p.name, to: { path: '/policies', query: { tab: 'policies', q: p.name } } })),
    },
  ]
  return all.filter((g) => g.hits.length)
})
const flat = computed(() => groups.value.flatMap((g) => g.hits))
const indexOf = (h: Hit) => flat.value.indexOf(h)

// Only the newest request's answer is shown (as in UsersView).
let loadSeq = 0
async function search() {
  const mine = ++loadSeq
  if (!ready.value) {
    users.value = devices.value = []
    return
  }
  const params = { q: q.value.trim(), limit: LIMIT }
  const [u, d] = await Promise.all([
    canAnywhere('core.users.read') ? api.get<Page<User>>('/users', params).catch(() => null) : null,
    canAnywhere('core.devices.read') ? api.get<Page<Device>>('/devices', params).catch(() => null) : null,
  ])
  if (mine !== loadSeq) return
  users.value = u?.items ?? []
  devices.value = d?.items ?? []
}

let debounce: number | undefined
watch(q, () => {
  active.value = 0
  window.clearTimeout(debounce)
  debounce = window.setTimeout(search, 200)
})
watch(flat, () => {
  if (active.value >= flat.value.length) active.value = 0
})

async function show() {
  q.value = ''
  users.value = devices.value = rooms.value = policies.value = []
  open.value = true
  // Rooms and policies are few: fetched once per open, filtered here.
  const [r, p] = await Promise.all([
    canAnywhere('core.rooms.read') ? api.get<Room[]>('/rooms').catch(() => []) : [],
    canAnywhere('core.policies.read') ? api.get<Policy[]>('/policies').catch(() => []) : [],
  ])
  if (open.value) [rooms.value, policies.value] = [r, p]
}

function close() {
  open.value = false
  loadSeq++ // an answer still on its way is dropped
  window.clearTimeout(debounce)
}

function go(h: Hit | undefined) {
  if (!h) return
  close()
  router.push(h.to)
}

function onKey(e: KeyboardEvent) {
  if (e.defaultPrevented) return // the page used it: remote control sends it to the PC
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    if (!open.value) show()
  }
}

function onInputKey(e: KeyboardEvent) {
  const n = flat.value.length
  if (e.key === 'ArrowDown' && n) active.value = (active.value + 1) % n
  else if (e.key === 'ArrowUp' && n) active.value = (active.value - 1 + n) % n
  else if (e.key === 'Enter') go(flat.value[active.value])
  else return
  e.preventDefault()
}

onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKey)
  window.clearTimeout(debounce)
})
</script>

<template>
  <button class="ghost small search-open" @click="show">{{ t('search.open') }} ({{ t('search.shortcut') }})</button>
  <Modal v-if="open" :title="t('search.open')" @close="close">
    <!-- @input.stop: a search box is not "edited", Escape closes without asking -->
    <input v-model="q" type="search" autofocus :placeholder="t('search.placeholder')" :aria-label="t('search.open')" @input.stop @keydown="onInputKey" />
    <p v-if="!ready" class="muted small">{{ t('search.type_more') }}</p>
    <div v-for="g in groups" :key="g.title" class="search-group">
      <div class="nav-group">{{ g.title }}</div>
      <button
        v-for="h in g.hits"
        :key="h.key"
        class="ghost search-hit"
        :class="{ active: indexOf(h) === active }"
        @mousemove="active = indexOf(h)"
        @click="go(h)"
      >{{ h.label }}</button>
    </div>
  </Modal>
</template>

<style scoped>
.search-open {
  margin: 0 0 0.5rem;
  width: 100%;
}
.search-hit {
  display: block;
  width: 100%;
  text-align: left;
}
.search-hit.active {
  background: var(--accent-soft, rgba(127, 127, 127, 0.2));
}
</style>
