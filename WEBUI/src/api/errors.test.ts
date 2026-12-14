// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The proxy's own error pages (HTML, not the server's JSON) are shown as a clear message.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { t } from '../i18n'
import { api, errorText } from './client'

const fetchMock = vi.fn()
beforeEach(() => vi.stubGlobal('fetch', fetchMock))
afterEach(() => vi.unstubAllGlobals())

async function failureOf(status: number, body: string, statusText = ''): Promise<string> {
  fetchMock.mockResolvedValueOnce(new Response(body, { status, statusText }))
  return api.get('/users').then(
    () => 'no error',
    (e) => errorText(e),
  )
}

describe('error text', () => {
  it("translates the proxy's 429 and 502 pages", async () => {
    const html = '<html><body><h1>503 Service Temporarily Unavailable</h1></body></html>'
    expect(await failureOf(429, html, 'Too Many Requests')).toBe(t('error.rate_limited'))
    expect(await failureOf(502, html, 'Bad Gateway')).toBe(t('error.unavailable'))
    expect(await failureOf(504, html)).toBe(t('error.unavailable'))
  })

  it("keeps the server's own answer", async () => {
    const json = JSON.stringify({ detail: 'the directory is not reachable', code: null })
    expect(await failureOf(503, json)).toBe('the directory is not reachable')
  })
})
