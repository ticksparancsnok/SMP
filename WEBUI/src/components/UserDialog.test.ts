// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, expect, it, vi } from 'vitest'
import UserDialog from './UserDialog.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), patch: vi.fn(), put: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
const ask = vi.hoisted(() => vi.fn())
vi.mock('../notify', () => ({ ask }))
vi.mock('vue-router', () => ({ onBeforeRouteLeave: () => {} }))
vi.mock('../session', () => ({
  session: { me: { id: 'me' } }, can: () => true, canAnywhere: () => true, grantableRoles: () => ['student'], hasModule: () => false,
}))

const dialog = (id: string) =>
  mount(UserDialog, {
    props: {
      user: { id, username: id, display_name: id, email: null, disabled: false, roles: [], groups: [], auth_source: 'local', can_edit: true } as never,
      rooms: [], groups: [], buildings: [],
    },
    global: { stubs: { teleport: true, transition: true } },
  })

beforeEach(() => vi.resetAllMocks())

it('has no password reset for yourself', () => {
  expect(dialog('me').find('#ud-f4').exists()).toBe(false)
  expect(dialog('anna').find('#ud-f4').exists()).toBe(true)
})

it('asks before a password that is shown once is closed', async () => {
  api.post.mockResolvedValue({ one_time_password: 'k7-otp', otp_expires_at: null, warnings: [] })
  const wrapper = dialog('anna')
  await wrapper.findAll('button.ghost').at(-1)!.trigger('click')
  await flushPromises()
  expect(wrapper.text()).toContain('k7-otp')
  ask.mockResolvedValueOnce(false)
  await wrapper.find('.modal-backdrop').trigger('mousedown')
  await flushPromises()
  expect(ask).toHaveBeenCalled()
  expect(wrapper.emitted('saved')).toBeUndefined()
  wrapper.unmount()
})
