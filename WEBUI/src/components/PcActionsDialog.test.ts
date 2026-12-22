// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

import { flushPromises, shallowMount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import PcActionsDialog from './PcActionsDialog.vue'
import type { ScreenDevice } from '../api/types'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
// The dictionaries get the classroom.actions.* keys separately: here the key is the text.
vi.mock('../i18n', () => ({ t: (key: string, p?: Record<string, unknown>) => (p ? `${key} ${JSON.stringify(p)}` : key) }))

const pc = (id: string, user: string | null, over: Partial<ScreenDevice> = {}) =>
  ({ id, hostname: id, display_name: id, user, online: true, can_power: true, can_logoff: true, can_open_url: true, ...over }) as ScreenDevice

type Vm = {
  able: unknown[]
  unable: number
  users: string[]
  urlOk: boolean
  canSend: boolean
  confirm: () => Promise<void>
  url: string
  browser: string
  error: string
}
const mount = (kind: string, targets: { roomId: string; device: ScreenDevice }[]) => {
  const wrapper = shallowMount(PcActionsDialog, { props: { kind: kind as 'shutdown', targets }, global: { stubs: { Modal: false, teleport: true } } })
  return { wrapper, vm: wrapper.vm as unknown as Vm }
}

describe('PcActionsDialog', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    api.post.mockImplementation(async () => ({ sent: 2, offline: 1, unsupported: 0, skipped: 1 }))
  })

  it('counts only the PCs that will get it, and explains a bad link once something is typed', async () => {
    const { wrapper } = mount('open_url', [
      { roomId: 'r1', device: pc('a', null) },
      { roomId: 'r1', device: pc('b', null, { can_open_url: false }) },
    ])
    const body = () => wrapper.text()
    expect(body()).toContain('classroom.actions.count {"count":1}') // the title counts 1, not 2
    expect(body()).not.toContain('classroom.actions.url_invalid')
    const input = wrapper.find('input[type=url]').element as HTMLInputElement
    input.value = 'example.com'
    input.dispatchEvent(new Event('input'))
    await wrapper.vm.$nextTick()
    expect(body()).toContain('classroom.actions.url_invalid')
  })

  it('sends one request per room and sums the answers', async () => {
    const { wrapper, vm } = mount('reboot', [
      { roomId: 'r1', device: pc('a', null) },
      { roomId: 'r2', device: pc('b', null) },
      { roomId: 'r1', device: pc('c', null) },
    ])
    await vm.confirm()
    await flushPromises()
    expect(api.post).toHaveBeenCalledTimes(2)
    expect(api.post).toHaveBeenCalledWith('/classroom/rooms/r1/actions', { kind: 'reboot', device_ids: ['a', 'c'] })
    expect(api.post).toHaveBeenCalledWith('/classroom/rooms/r2/actions', { kind: 'reboot', device_ids: ['b'] })
    expect(wrapper.emitted('done')![0]).toEqual([{ sent: 4, offline: 2, unsupported: 0, skipped: 2, already_on: 0, no_relay: 0 }])
    expect(wrapper.emitted('close')).toBeTruthy()
  })

  it('lists the signed-in users (once each) as a warning', () => {
    const { vm } = mount('shutdown', [
      { roomId: 'r1', device: pc('a', 'anna') },
      { roomId: 'r1', device: pc('b', 'anna') },
      { roomId: 'r1', device: pc('c', 'bela') },
      { roomId: 'r1', device: pc('d', null) },
    ])
    expect(vm.users).toEqual(['anna', 'bela'])
  })

  it('leaves out PCs whose agent cannot do it, and disables confirm when none can', async () => {
    const targets = [
      { roomId: 'r1', device: pc('a', null) },
      { roomId: 'r1', device: pc('b', null, { can_logoff: false }) },
    ]
    const some = mount('logoff', targets)
    expect(some.vm.unable).toBe(1)
    await some.vm.confirm()
    expect(api.post).toHaveBeenCalledWith('/classroom/rooms/r1/actions', { kind: 'logoff', device_ids: ['a'] })

    const none = mount('logoff', [targets[1]!])
    expect(none.vm.canSend).toBe(false)
  })

  it('open_url needs an http(s) link and sends it with the browser', async () => {
    const { vm } = mount('open_url', [{ roomId: 'r1', device: pc('a', 'anna') }])
    expect(vm.canSend).toBe(false)
    vm.url = 'javascript:alert(1)'
    expect(vm.urlOk).toBe(false)
    vm.url = 'ftp://x.hu'
    expect(vm.urlOk).toBe(false)
    vm.url = ' https://example.com/a '
    vm.browser = 'edge'
    expect(vm.canSend).toBe(true)
    await vm.confirm()
    expect(api.post).toHaveBeenCalledWith('/classroom/rooms/r1/actions', {
      kind: 'open_url',
      device_ids: ['a'],
      url: 'https://example.com/a',
      browser: 'edge',
    })
  })

  it('after a failure in a later room, a retry does not send to the earlier room again', async () => {
    api.post.mockResolvedValueOnce({ sent: 1, offline: 0, unsupported: 0, skipped: 0 })
    api.post.mockRejectedValueOnce(new Error('boom'))
    const { wrapper, vm } = mount('shutdown', [
      { roomId: 'r1', device: pc('a', null) },
      { roomId: 'r2', device: pc('b', null) },
    ])
    await vm.confirm()
    expect(vm.error).toBe('boom')
    expect(wrapper.emitted('done')).toBeUndefined()
    api.post.mockResolvedValueOnce({ sent: 1, offline: 0, unsupported: 0, skipped: 0 })
    await vm.confirm()
    expect(api.post).toHaveBeenCalledTimes(3)
    expect(wrapper.emitted('done')![0]).toEqual([{ sent: 2, offline: 0, unsupported: 0, skipped: 0, already_on: 0, no_relay: 0 }])
  })
})
