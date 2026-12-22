// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// A request made when nobody has used the page for a minute (a page refreshing itself) says
// so, and doesn't keep an idle session alive on the server.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, BACKGROUND_HEADER } from './client'

const fetchMock = vi.fn()

function sentHeaders(): Record<string, string> {
  const init = fetchMock.mock.calls.at(-1)?.[1] as RequestInit
  return init.headers as Record<string, string>
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] })
  fetchMock.mockReset().mockImplementation(async () => new Response('{}', { status: 200 }))
  vi.stubGlobal('fetch', fetchMock)
  window.dispatchEvent(new Event('keydown')) // someone uses the page now
})

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('background requests', () => {
  it('are not marked while someone uses the page', async () => {
    vi.advanceTimersByTime(30_000)
    await api.get('/dashboard')
    expect(sentHeaders()[BACKGROUND_HEADER]).toBeUndefined()
  })

  it('are marked after a minute without input, until the next input', async () => {
    vi.advanceTimersByTime(61_000)
    await api.get('/dashboard')
    expect(sentHeaders()[BACKGROUND_HEADER]).toBe('1')
    await api.post('/classroom/rooms/r1/watch', {})
    expect(sentHeaders()[BACKGROUND_HEADER]).toBe('1')

    window.dispatchEvent(new Event('pointerdown'))
    await api.get('/dashboard')
    expect(sentHeaders()[BACKGROUND_HEADER]).toBeUndefined()
  })
})

describe('keepalive', () => {
  it('is set on DELETE only', async () => {
    await api.get('/x')
    expect((fetchMock.mock.calls.at(-1)?.[1] as RequestInit).keepalive).toBe(false)
    await api.del('/x')
    expect((fetchMock.mock.calls.at(-1)?.[1] as RequestInit).keepalive).toBe(true)
  })
})
