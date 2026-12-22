// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// "In effect" follows the assignment's schedule and the clock, while the page stays open.
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { t } from '../i18n'
import { session } from '../session'
import PoliciesView from './PoliciesView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
const denied = vi.hoisted(() => new Set<string>())
vi.mock('../session', () => ({
  session: { me: null, modules: [] as unknown[] },
  can: (code: string) => !denied.has(code),
  canAnywhere: () => true,
  canInBuilding: () => true,
  hasModule: () => true,
}))
const route = vi.hoisted(() => ({ query: {} as Record<string, string> }))
vi.mock('vue-router', () => ({ useRoute: () => route, RouterLink: { template: '<a><slot /></a>' } }))

const policy = { id: 'p1', kind: 'dns', name: 'Lesson filter', building_id: null, description: '', data: {}, updated_at: '' }
const lessons = {
  id: 's1',
  name: 'Lessons',
  building_id: null,
  timezone: 'Europe/Budapest',
  windows: [{ days: [0, 1, 2, 3, 4], start: '08:00', end: '16:00' }],
}
const base = { policy_id: 'p1', target_type: 'org', target_id: null, priority: 0, label: '', enabled: true, starts_at: null, ends_at: null }

beforeEach(() => {
  route.query = {}
  vi.resetAllMocks()
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] })
  api.get.mockImplementation((path: string) => {
    if (path === '/policies') return Promise.resolve([policy])
    if (path === '/schedules') return Promise.resolve([lessons])
    if (path === '/policy-assignments')
      return Promise.resolve([
        { ...base, id: 'a1', schedule_id: 's1' },
        { ...base, id: 'a2', schedule_id: null, label: 'exam', ends_at: '2026-12-14T07:30:00Z' },
      ])
    return Promise.resolve([])
  })
})
afterEach(() => {
  vi.useRealTimers()
  denied.clear()
  session.modules = []
})

const badges = (w: ReturnType<typeof mount>) => w.findAll('tbody .badge.ok, tbody .badge.closed').map((b) => b.text())

describe('PoliciesView "In effect"', () => {
  it('follows the schedule and the end time', async () => {
    vi.setSystemTime(Date.parse('2026-12-14T07:20:00Z')) // Monday 08:20 in Budapest: a lesson
    const wrapper = mount(PoliciesView, { global: { stubs: { Modal: true, Pager: true, RemotePicker: true, SchemaForm: true } } })
    await flushPromises()
    expect(badges(wrapper)).toEqual([t('policies.in_effect'), t('policies.in_effect')])

    await vi.advanceTimersByTimeAsync(15 * 60_000) // 08:35: the exam override ended
    expect(badges(wrapper)).toEqual([t('policies.in_effect'), t('policies.inactive')])

    vi.setSystemTime(Date.parse('2026-12-14T21:00:00Z')) // 22:00 at night: no lesson
    await vi.advanceTimersByTimeAsync(15_000)
    expect(badges(wrapper)).toEqual([t('policies.inactive'), t('policies.inactive')])
    wrapper.unmount()
  })

  it('asks the server about lessons, for what applies only during them', async () => {
    let lesson_on = true
    api.get.mockImplementation((path: string) =>
      Promise.resolve(
        path === '/policies'
          ? [policy]
          : path === '/policy-assignments'
            ? [{ ...base, id: 'a1', schedule_id: null, during_lessons: true, lesson_group_id: 'g1', lesson_group_name: '9.A', lesson_on }]
            : [],
      ),
    )
    const wrapper = mount(PoliciesView, { global: { stubs: { Modal: true, Pager: true, RemotePicker: true, SchemaForm: true } } })
    await flushPromises()
    expect(badges(wrapper)).toEqual([t('policies.in_effect')])
    expect(wrapper.text()).toContain(t('policies.during_lessons_of', { group: '9.A' }))

    lesson_on = false // the lesson ended
    await vi.advanceTimersByTimeAsync(90_000)
    expect(badges(wrapper)).toEqual([t('policies.inactive')])
    wrapper.unmount()
  })
})

describe('PoliciesView exam preset', () => {
  it('offers only DNS policies', async () => {
    const tunnel = { ...policy, id: 'p2', kind: 'tunnel', name: 'VPN' }
    api.get.mockImplementation((path: string) => Promise.resolve(path === '/policies' ? [tunnel, policy] : []))
    const Modal = { template: '<div><slot /></div>' }
    const wrapper = mount(PoliciesView, { global: { stubs: { Modal, Pager: true, RemotePicker: true, SchemaForm: true } } })
    await flushPromises()
    await wrapper.findAll('button').find((b) => b.text() === t('policies.new_assignment'))!.trigger('click')
    await flushPromises()
    const options = () => wrapper.findAll('#pol-f8 option').map((o) => o.attributes('value'))
    expect(options()).toEqual(['p2', 'p1'])

    await wrapper.findAll('button').find((b) => b.text() === t('policies.exam', { minutes: 45 }))!.trigger('click')
    expect(options()).toEqual(['p1'])
    expect((wrapper.find('#pol-f8').element as HTMLSelectElement).value).toBe('p1')
    wrapper.unmount()
  })
})

describe('PoliciesView registry kind', () => {
  const registry = { ...policy, id: 'p3', kind: 'registry', name: 'Browser home', data: { items: [{ key: 'SOFTWARE\\X', name: 'Home', type: 'string', data: 'a' }] } }
  const mod = (name: string, policy_permission: string | null) => ({ name, title: name, policy_schema: { type: 'object', properties: {} }, policy_permission })
  const Modal = { template: '<div><slot /></div>' }
  const stubs = { Modal, Pager: true, RemotePicker: true }
  const click = (w: ReturnType<typeof mount>, label: string) => w.findAll('button').find((b) => b.text() === label)!.trigger('click')
  async function mountView(tab: string) {
    route.query = { tab }
    api.get.mockImplementation((path: string) => Promise.resolve(path === '/policies' ? [registry, policy] : []))
    api.patch.mockResolvedValue({})
    session.modules = [mod('dns', null), mod('registry', 'registry.write')] as never
    const w = mount(PoliciesView, { global: { stubs } })
    await flushPromises()
    return w
  }
  afterEach(() => {
    route.query = {}
  })

  it('edits the values as rows and saves them as {items}', async () => {
    const w = await mountView('policies')
    await click(w, t('common.edit')) // the first row is the registry policy
    await flushPromises()
    expect(w.find('#pol-f1').exists()).toBe(true)
    const key = w.find<HTMLInputElement>('input.mono')
    expect(key.element.value).toBe('SOFTWARE\\X')
    await key.setValue('SOFTWARE\\Y')
    await w.find('form').trigger('submit')
    await flushPromises()
    expect(api.patch).toHaveBeenCalledWith('/policies/p3', expect.objectContaining({ data: { items: [{ key: 'SOFTWARE\\Y', name: 'Home', type: 'string', data: 'a' }] } }))
    w.unmount()
  })

  it('opens JSON that is not {items: [...]} as text', async () => {
    registry.data = { items: 'x' } as never
    const w = await mountView('policies')
    await click(w, t('common.edit'))
    await flushPromises()
    expect(w.find('textarea.mono').exists()).toBe(true)
    registry.data = { items: [{ key: 'SOFTWARE\\X', name: 'Home', type: 'string', data: 'a' }] }
    w.unmount()
  })

  it('hides the kind from users without its permission', async () => {
    denied.add('registry.write')
    const w = await mountView('policies')
    await click(w, t('policies.new_policy'))
    expect(w.findAll('#pol-f1 option').map((o) => o.attributes('value'))).toEqual(['dns'])
    w.unmount()

    route.query = {}
    const a = await mountView('assignments')
    await click(a, t('policies.new_assignment'))
    await flushPromises()
    expect(a.findAll('#pol-f8 option').map((o) => o.attributes('value'))).toEqual(['p1'])
    a.unmount()
  })

  it('offers the kind and its policies to users with the permission', async () => {
    const w = await mountView('policies')
    await click(w, t('policies.new_policy'))
    expect(w.findAll('#pol-f1 option').map((o) => o.attributes('value'))).toEqual(['dns', 'registry'])
    w.unmount()
  })
})

describe('PoliciesView policies tab', () => {
  const mountView = async () => {
    route.query = { tab: 'policies', q: 'lesson' }
    const wrapper = mount(PoliciesView, {
      global: { stubs: { Modal: { template: '<div><slot /></div>' }, Pager: true, RemotePicker: true, SchemaForm: true } },
    })
    await flushPromises()
    return wrapper
  }

  it('copies a policy as a new one with a new name, assignments not copied', async () => {
    api.post.mockResolvedValue({})
    const wrapper = await mountView()
    expect((wrapper.find('input[type=search]').element as HTMLInputElement).value).toBe('lesson') // ?q= link
    await wrapper.findAll('button').find((b) => b.text() === t('common.copy'))!.trigger('click')
    await flushPromises()
    expect((wrapper.find('#pol-f2').element as HTMLInputElement).value).toBe(t('policies.copy_name', { name: policy.name }))
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/policies', expect.objectContaining({ kind: 'dns', building_id: null }))
    expect(api.patch).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
