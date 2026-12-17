// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The Members dialog: saving replaces the whole membership, so it may only be saved
// once the current members of the group that is open have loaded.
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Group, Member, User } from '../api/types'
import { t } from '../i18n'
import GroupsView from './GroupsView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }), RouterLink: { template: '<a><slot /></a>' } }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({
  session: { me: null, modules: [] },
  can: () => true,
  canAnywhere: () => true,
  canInBuilding: () => true,
  savePreferences: () => {},
}))

function deferred<T>() {
  let resolve!: (v: T) => void
  let reject!: (e: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

const groups = [
  { id: 'ga', name: 'Group A', kind: 'class', description: '', building_ids: [], member_count: 1, teachers: [] },
  { id: 'gb', name: 'Group B', kind: 'class', description: '', building_ids: [], member_count: 1, teachers: [] },
] as unknown as Group[]
const users = [
  { id: 'u1', username: 'one', display_name: 'User One' },
  { id: 'u2', username: 'two', display_name: 'User Two' },
] as unknown as User[]
const members = (...ids: string[]) => ids.map((id) => ({ id })) as unknown as Member[]

// The members request of each group, answered by the test.
let pending: Record<string, ReturnType<typeof deferred<Member[]>>[]>
let wrapper: VueWrapper

beforeEach(() => {
  vi.resetAllMocks()
  pending = {}
  api.get.mockImplementation((path: string) => {
    if (path === '/groups') return Promise.resolve(groups)
    if (path === '/buildings') return Promise.resolve([])
    if (path === '/users') return Promise.resolve({ items: users, total: users.length })
    const m = /^\/groups\/(\w+)\/members$/.exec(path)
    if (m) {
      const d = deferred<Member[]>()
      ;(pending[m[1]!] ??= []).push(d)
      return d.promise
    }
    return Promise.reject(new Error(`unexpected GET ${path}`))
  })
  api.put.mockResolvedValue(undefined)
})
afterEach(() => wrapper?.unmount())

async function mountView() {
  wrapper = mount(GroupsView, { global: { stubs: { teleport: true } } })
  await flushPromises()
}

async function openMembers(groupIndex: number) {
  const buttons = wrapper.findAll('button').filter((b) => b.text() === t('groups.members'))
  await buttons[groupIndex]!.trigger('click')
  await flushPromises()
}

const button = (label: string) => wrapper.findAll('button').find((b) => b.text() === label)!
const saveButton = () => button(t('common.save'))
const checkboxes = () => wrapper.findAll<HTMLInputElement>('.check-list input[type="checkbox"]')
const checkedIds = () =>
  checkboxes()
    .map((c, i) => (c.element.checked ? users[i]!.id : null))
    .filter(Boolean)

describe('GroupsView members dialog', () => {
  it('disables Save and the checkboxes until the current members have loaded', async () => {
    await mountView()
    await openMembers(0)

    expect(checkboxes()).toHaveLength(2)
    expect(saveButton().element.disabled).toBe(true)
    expect(checkboxes().every((c) => c.element.disabled)).toBe(true)
    await saveButton().trigger('click')
    expect(api.put).not.toHaveBeenCalled()

    pending.ga![0]!.resolve(members('u1'))
    await flushPromises()

    expect(saveButton().element.disabled).toBe(false)
    expect(checkboxes().every((c) => !c.element.disabled)).toBe(true)
    expect(checkedIds()).toEqual(['u1'])
    await checkboxes()[1]!.trigger('change')
    await saveButton().trigger('click')
    expect(api.put).toHaveBeenCalledWith('/groups/ga/members', ['u1', 'u2'])
  })

  it('keeps Save disabled when the members could not be loaded', async () => {
    await mountView()
    await openMembers(0)

    pending.ga![0]!.reject(new Error('members unavailable'))
    await flushPromises()

    expect(wrapper.text()).toContain('members unavailable')
    expect(saveButton().element.disabled).toBe(true)
    await saveButton().trigger('click')
    expect(api.put).not.toHaveBeenCalled()
  })

  it('ignores a late answer for a group opened before', async () => {
    await mountView()
    await openMembers(0)
    await button(t('common.close')).trigger('click')
    await openMembers(1)

    pending.gb![0]!.resolve(members('u2'))
    await flushPromises()
    pending.ga![0]!.resolve(members('u1')) // Group A's answer arrives last
    await flushPromises()

    expect(checkedIds()).toEqual(['u2'])
    await saveButton().trigger('click')
    expect(api.put).toHaveBeenCalledWith('/groups/gb/members', ['u2'])
  })

  it('ignores a late answer after the dialog was closed', async () => {
    await mountView()
    await openMembers(0)
    await button(t('common.close')).trigger('click')
    pending.ga![0]!.resolve(members('u1'))
    await flushPromises()

    // opened again: nothing is marked or savable before this load answers
    await openMembers(0)
    expect(checkedIds()).toEqual([])
    expect(saveButton().element.disabled).toBe(true)
  })
})
