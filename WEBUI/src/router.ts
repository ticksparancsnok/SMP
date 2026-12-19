// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

import { createRouter, createWebHistory } from 'vue-router'
import { canAnywhere, isStaff, loadSession, PLANNED, session } from './session'

// Each route may declare meta.perm: the nav hides it and the guard redirects home
// when the user lacks it (the API enforces permissions regardless).
const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', component: () => import('./views/LoginView.vue'), meta: { public: true } },
    // Logged in, but without the app shell: shown until an admin-set password is replaced.
    { path: '/change-password', component: () => import('./views/ChangePasswordView.vue'), meta: { bare: true } },
    { path: '/', component: () => import('./views/DashboardView.vue') },
    { path: '/account', component: () => import('./views/AccountView.vue') },
    { path: '/users', component: () => import('./views/UsersView.vue'), meta: { perm: 'core.users.read' } },
    { path: '/groups', component: () => import('./views/GroupsView.vue'), meta: { perm: 'core.groups.read' } },
    { path: '/buildings', component: () => import('./views/BuildingsView.vue'), meta: { perm: 'core.buildings.read' } },
    { path: '/rooms', component: () => import('./views/RoomsView.vue'), meta: { perm: 'core.rooms.read' } },
    { path: '/devices', component: () => import('./views/DevicesView.vue'), meta: { perm: 'core.devices.read' } },
    { path: '/policies', component: () => import('./views/PoliciesView.vue'), meta: { perm: 'core.policies.read' } },
    { path: '/audit', component: () => import('./views/AuditView.vue'), meta: { perm: 'core.audit.read' } },
    {
      path: '/domain-controllers',
      component: () => import('./views/DomainControllersView.vue'),
      meta: { perm: 'core.settings.read' },
    },
    { path: '/versions', component: () => import('./views/VersionsView.vue'), meta: { perm: 'core.settings.read' } },
    { path: '/modules', component: () => import('./views/ModulesView.vue'), meta: { perm: 'core.modules.manage' } },
    { path: '/settings', component: () => import('./views/SettingsView.vue'), meta: { perm: 'core.settings.view' } },
    {
      path: '/shortlinks',
      component: () => import('./views/ShortlinksView.vue'),
      meta: { perm: 'shortlinks.links.create' },
    },
    {
      path: '/classroom',
      component: () => import('./views/ClassroomView.vue'),
      meta: { perm: 'classroom.screens.view' },
    },
    {
      path: '/software',
      component: () => import('./views/SoftwareView.vue'),
      meta: { perm: 'software.status.read' },
    },
    {
      path: '/dns',
      component: () => import('./views/DnsView.vue'),
      meta: { perm: 'dns.blocklist.read' },
    },
    {
      path: '/timetable',
      component: () => import('./views/TimetableView.vue'),
      meta: { perm: 'timetable.lessons.read' },
    },
    {
      path: '/files',
      component: () => import('./views/FilesView.vue'),
      meta: { perm: 'files.own' },
    },
    // Planned services, modules without a UI yet, and unknown paths.
    { path: '/:pathMatch(.*)*', component: () => import('./views/PlaceholderView.vue') },
  ],
})

router.beforeEach(async (to) => {
  if (!session.loaded) {
    // A failure other than 401 is kept in session.failed and shown by App.vue: let
    // the navigation finish so there is something on screen (it used to stay blank).
    await loadSession().catch(() => {})
    if (session.failed) return true
  }
  if (to.meta.public) return session.me && to.path === '/login' ? '/' : true
  if (!session.me) return { path: '/login', query: to.fullPath !== '/' ? { next: to.fullPath } : {} }
  if (session.me.must_change_password) {
    if (to.path === '/change-password') return true
    return { path: '/change-password', query: to.fullPath !== '/' ? { next: to.fullPath } : {} }
  }
  if (to.path === '/change-password') return '/'
  const perm = to.meta.perm as string | undefined
  if (perm && !canAnywhere(perm)) return '/'
  if (!isStaff() && PLANNED.some((p) => p.path === to.path)) return '/'
  return true
})

// After an upgrade the hashed chunks an open tab knows of are gone, so a lazy route's
// import fails ("Failed to fetch dynamically imported module") and the menu seems to do
// nothing. Load the target page from the server instead: that brings the new build.
// Only once per target within a minute, so a server that is really down doesn't loop.
const CHUNK_ERROR = /dynamically imported module|module script failed|Unable to preload CSS/i
const RELOAD_KEY = 'smp.chunkReload'

export function isChunkLoadError(err: unknown): boolean {
  return err instanceof Error && CHUNK_ERROR.test(err.message)
}

export function reloadForChunkError(err: unknown, fullPath: string, go = (path: string) => location.assign(path)): boolean {
  if (!isChunkLoadError(err)) return false
  try {
    const last = JSON.parse(sessionStorage.getItem(RELOAD_KEY) ?? 'null') as { path: string; at: number } | null
    if (last && last.path === fullPath && Date.now() - last.at < 60_000) return false
    sessionStorage.setItem(RELOAD_KEY, JSON.stringify({ path: fullPath, at: Date.now() }))
  } catch {
    // no sessionStorage: reload anyway
  }
  go(fullPath)
  return true
}

router.onError((err, to) => {
  reloadForChunkError(err, to.fullPath)
})

export default router
