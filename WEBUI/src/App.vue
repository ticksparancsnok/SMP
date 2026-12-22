<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, RouterView, useRoute, useRouter } from 'vue-router'
import LangSwitch from './components/LangSwitch.vue'
import ThemeSwitch from './components/ThemeSwitch.vue'
import LegalNotice from './components/LegalNotice.vue'
import Notices from './components/Notices.vue'
import SearchPalette from './components/SearchPalette.vue'
import { roleLabel } from './format'
import { t } from './i18n'
import { canAnywhere, loadSession, logout, navSections, session } from './session'
import { theme } from './theme'
import logoDark from '../Assets/SMP-logo-dark.png'
import logoLight from '../Assets/SMP-logo.png'

const route = useRoute()
const router = useRouter()
const navOpen = ref(false)
// the logo with dark lines on the light theme, light lines otherwise
const logo = computed(() => (theme.value === 'light' ? logoLight : logoDark))

const sections = computed(() => navSections())
const roleText = computed(() =>
  [...new Set((session.me?.roles ?? []).map((r) => roleLabel(r.role)))].join(', '),
)

watch(
  () => route.fullPath,
  () => (navOpen.value = false),
)

// The first session load failed (server restarting, rate limit): try again every few
// seconds and on the button; once it works, run the navigation again from the start
// so its guards (login page, permissions) apply.
let retryTimer = 0
let retrying = false
async function retryLoad() {
  if (retrying) return
  retrying = true
  try {
    await loadSession()
  } catch {
    /* still failing: session.failed has the new reason */
  } finally {
    retrying = false
  }
  if (!session.failed) router.replace({ path: route.path, query: route.query, hash: route.hash, force: true })
}
watch(
  () => session.failed,
  (failed) => {
    window.clearInterval(retryTimer)
    if (failed) retryTimer = window.setInterval(retryLoad, 5000)
  },
  { immediate: true },
)
onBeforeUnmount(() => window.clearInterval(retryTimer))

// A feature switched on/off (Modules page) in another tab or by another admin: refetch the manifest and
// permissions when this tab gets focus again, and every minute while it is visible. A page whose permission is
// gone is left (its live view and thumbnails stop with it).
const REFRESH_MS = 60_000
const COALESCE_MS = 2_000 // a tab switch fires visibilitychange and focus together: one request
let lastRefresh = 0
async function refreshSession() {
  if (document.hidden || !session.me) return
  if (Date.now() - lastRefresh < COALESCE_MS) return
  lastRefresh = Date.now()
  try {
    await loadSession()
  } catch {
    return // offline or server restarting: try again next time
  }
  const perm = route.meta.perm as string | undefined
  if (session.me && perm && !canAnywhere(perm)) router.replace('/')
}
let refreshTimer: number | undefined
onMounted(() => {
  document.addEventListener('visibilitychange', refreshSession)
  window.addEventListener('focus', refreshSession)
  refreshTimer = window.setInterval(refreshSession, REFRESH_MS)
})
onBeforeUnmount(() => {
  document.removeEventListener('visibilitychange', refreshSession)
  window.removeEventListener('focus', refreshSession)
  window.clearInterval(refreshTimer)
})

async function signOut() {
  await logout()
  router.push('/login')
}
</script>

<template>
  <RouterView v-if="route.meta.public || route.meta.bare" />
  <div v-else-if="session.me" class="shell" :class="{ 'nav-open': navOpen }">
    <header class="topbar">
      <button class="ghost" :aria-label="t('app.menu')" :aria-expanded="navOpen" @click="navOpen = !navOpen">☰</button>
      <img class="topbar-logo" :src="logo" alt="SMP" width="164" height="144" />
    </header>
    <div class="backdrop" @click="navOpen = false"></div>
    <aside class="sidebar">
      <div class="brand">
        <!-- width/height: the file's real size, so the browser reserves the space (no
             jump while loading); CSS sets the displayed size (app.css, "brand") -->
        <img class="brand-logo" :src="logo" alt="SMP" width="164" height="144" />
      </div>
      <nav class="nav">
        <SearchPalette />
        <template v-for="s in sections" :key="s.title">
          <div class="nav-group">{{ s.title }}</div>
          <RouterLink
            v-for="e in s.entries"
            :key="e.path"
            :to="e.path"
            :class="{ off: e.planned }"
            :title="e.planned ? t('common.in_development') : ''"
          >
            <span class="ico">{{ e.icon }}</span>{{ e.title }}
          </RouterLink>
        </template>
      </nav>
      <div class="sidebar-foot">
        <div class="who" :title="`${session.me.display_name || session.me.username} · ${roleText} · ${session.me.org_name}`">
          <strong>{{ session.me.display_name || session.me.username }}</strong><br />
          {{ roleText }} · {{ session.me.org_name }}
        </div>
        <div class="row" style="align-items: center; justify-content: space-between">
          <button class="ghost small" @click="signOut">{{ t('common.sign_out') }}</button>
          <div class="row" style="gap: 8px">
            <ThemeSwitch />
            <LangSwitch />
          </div>
        </div>
        <LegalNotice class="sidebar-legal" />
      </div>
    </aside>
    <main class="main">
      <!-- one wrapper element: Transition needs a single root, and many views have several.
           Keyed by path, so a ?tab= change does not replay the animation. -->
      <RouterView v-slot="{ Component }">
        <Transition name="page" mode="out-in">
          <div :key="route.path"><component :is="Component" /></div>
        </Transition>
      </RouterView>
    </main>
  </div>
  <div v-else-if="session.failed" class="load-failed" role="alert">
    <p>{{ t('app.load_failed', { error: session.failed }) }}</p>
    <button @click="retryLoad">{{ t('app.retry') }}</button>
  </div>
  <Notices />
</template>
