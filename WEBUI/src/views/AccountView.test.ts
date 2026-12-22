// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The "Date and time" card: a choice is saved on the account and changes how dates show at once.
import { mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { clock } from '../format'
import { session } from '../session'
import AccountView from './AccountView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))

const setMe = (kind: string) => {
  session.me = {
    kind,
    username: 'kiss.peter',
    display_name: 'Kiss Péter',
    org_name: 'School',
    roles: [],
    permissions: [],
    preferences: { page_size: {} },
  } as never
}

beforeEach(() => {
  vi.useFakeTimers()
  api.patch.mockResolvedValue({})
  setMe('user')
})

afterEach(() => {
  vi.useRealTimers()
  session.me = null
})

describe('the date and time card', () => {
  it('saves a choice and the clock follows at once', async () => {
    const wrapper = mount(AccountView)
    expect(clock.date).toBe('ymd')
    await wrapper.get('#acc-date').setValue('dmy')
    await wrapper.get('#acc-time').setValue('12h')
    expect(clock).toMatchObject({ date: 'dmy', time: '12h' })
    expect(session.me?.preferences).toMatchObject({ date_format: 'dmy', time_format: '12h' })
    await vi.advanceTimersByTimeAsync(700)
    expect(api.patch).toHaveBeenCalledWith('/auth/preferences', expect.objectContaining({ date_format: 'dmy', time_format: '12h' }))
  })

  it('shows an example for every option without changing the choice', () => {
    const wrapper = mount(AccountView)
    const dates = wrapper.get('#acc-date').findAll('option').map((o) => o.text())
    expect(dates[0]).toMatch(/\(\d{4}-\d{2}-\d{2}\)/)
    expect(dates[1]).toMatch(/\(\d{2}\.\d{2}\.\d{4}\)/)
    expect(dates[2]).toMatch(/\(\d{2}\/\d{2}\/\d{4}\)/)
    expect(wrapper.get('#acc-time').findAll('option')[1].text()).toMatch(/\(\d{1,2}:\d{2} [AP]M\)/)
    expect(clock).toMatchObject({ date: 'ymd', time: '24h' })
  })

  it('is not offered to an API token', () => {
    setMe('token')
    expect(mount(AccountView).find('#acc-date').exists()).toBe(false)
  })
})
