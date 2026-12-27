// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The hosts import's progress is asked for one request at a time, however slow the server answers.
import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '../api/client'
import { t } from '../i18n'
import DnsView from './DnsView.vue'

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), patch: vi.fn(), del: vi.fn(), uploadWithProgress: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({ ...(await importOriginal<typeof import('../api/client')>()), api }))
vi.mock('../session', () => ({ session: { me: null, modules: [] }, can: () => true, canAnywhere: () => true }))
vi.mock('vue-router', () => ({ useRoute: () => ({ query: {} }), useRouter: () => ({ replace: vi.fn() }), RouterLink: { template: '<a><slot /></a>' } }))

const job = (state: string) => ({
  id: 'j1', state, progress: 0.5, progress_current: 1, progress_total: 2, file_bytes: 10, new: 1, existing: 0, skipped: 0,
  added: null, sync_ok: null, error: null,
})

let answers: Array<(v: unknown) => void> = []
let refusals: Array<(e: unknown) => void> = []
let jobAsks = 0

beforeEach(() => {
  vi.resetAllMocks()
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] })
  answers = []
  refusals = []
  jobAsks = 0
  api.get.mockImplementation((path: string) => {
    if (path === '/dns/blocklist/imports/j1') {
      jobAsks++
      return new Promise((resolve, reject) => {
        answers.push(resolve)
        refusals.push(reject)
      }) // answered by the test, when it wants
    }
    if (path === '/dns/blocklist' || path === '/dns/blocklist/imports/j1/domains') return Promise.resolve({ items: [], total: 0 })
    if (path === '/dns/status') return Promise.resolve({ entries: 0, allowlist_entries: 0, builtin_blocklist: [], sinkhole_url: '', sync_configured: true, block_page_language: 'hu', max_entries: 2000000, sync_too_large: false })
    if (path === '/dns/allowlist') return Promise.resolve({ entries: [], public_suffixes: 0, public_suffix_source: '' })
    return Promise.resolve([])
  })
  api.uploadWithProgress.mockResolvedValue(job('checking'))
  api.del.mockResolvedValue(undefined)
})
afterEach(() => {
  vi.useRealTimers()
})

async function startImport() {
  const wrapper = mount(DnsView, { global: { stubs: { Modal: { template: '<div><slot /></div>' }, Pager: true, LangSwitch: true } } })
  await flushPromises()
  const open = wrapper.findAll('button').find((b) => b.text() === t('dns.hosts_import'))
  expect(open).toBeTruthy()
  await open!.trigger('click')
  const input = wrapper.find('input[type="file"]')
  Object.defineProperty(input.element, 'files', { value: [new File(['0.0.0.0 a.example'], 'hosts.txt')] })
  await input.trigger('change')
  await flushPromises()
  return wrapper
}

describe('DnsView hosts import', () => {
  it('asks for the progress only after the last answer came', async () => {
    const wrapper = await startImport()

    await vi.advanceTimersByTimeAsync(5000) // a slow server: the first request is still open
    expect(jobAsks).toBe(1)
    answers[0]!(job('checking'))
    await flushPromises()
    await vi.advanceTimersByTimeAsync(400)
    expect(jobAsks).toBe(2) // the next one only now
    answers[1]!(job('ready'))
    await flushPromises()
    await vi.advanceTimersByTimeAsync(5000)
    expect(jobAsks).toBe(2) // ready: no more polling
    wrapper.unmount()
  })

  it('goes on asking after a request without an answer, and stops when the server refuses', async () => {
    const wrapper = await startImport()
    await vi.advanceTimersByTimeAsync(400)
    refusals[0]!(new TypeError('Failed to fetch'))
    await flushPromises()
    expect(wrapper.find('.alert.err').exists()).toBe(true)
    await vi.advanceTimersByTimeAsync(2000)
    expect(jobAsks).toBe(2)
    answers[1]!(job('checking'))
    await flushPromises()
    expect(wrapper.find('.alert.err').exists()).toBe(false)
    await vi.advanceTimersByTimeAsync(400)
    refusals[2]!(new ApiError(404, 'gone', 'not_found'))
    await flushPromises()
    await vi.advanceTimersByTimeAsync(5000)
    expect(jobAsks).toBe(3)
    wrapper.unmount()
  })
})
