// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The login form: a phone keyboard must not capitalise or "correct" the username, and a
// space it adds after the name is not sent.
import { flushPromises, mount } from '@vue/test-utils'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import LoginView from './LoginView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({ session: { me: null, modules: [] }, loadSession: vi.fn() }))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }), useRouter: () => ({ replace: vi.fn() }) }))
vi.mock('../components/LegalNotice.vue', () => ({ default: { template: '<div />' } }))
vi.mock('../components/LangSwitch.vue', () => ({ default: { template: '<div />' } }))

beforeEach(() => {
  vi.resetAllMocks()
  api.post.mockResolvedValue({})
})

describe('the login form', () => {
  it('leaves the username as typed: no capitals, corrections or spell check', () => {
    const input = mount(LoginView).get('#u')
    expect(input.attributes('autocapitalize')).toBe('none')
    expect(input.attributes('autocorrect')).toBe('off')
    expect(input.attributes('spellcheck')).toBe('false')
    expect(input.attributes('autocomplete')).toBe('username')
  })

  it('sends the username without surrounding spaces, the password as typed', async () => {
    const wrapper = mount(LoginView)
    await wrapper.get('#u').setValue(' kiss.peter ')
    await wrapper.get('#p').setValue(' secret ')
    await wrapper.get('form').trigger('submit')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/auth/login', { username: 'kiss.peter', password: ' secret ' })
  })
})
