// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Classroom thumbnails: a few requests at a time, paced, and asked for again when refused.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createFrameLoader } from './frameLoader'

type Answer = (status: number) => void
let requests: { url: string; answer: Answer }[]
let inFlight: number
let maxInFlight: number

beforeEach(() => {
  vi.useFakeTimers()
  requests = []
  inFlight = 0
  maxInFlight = 0
  vi.stubGlobal(
    'fetch',
    vi.fn(
      (url: string) =>
        new Promise<Response>((resolve) => {
          inFlight++
          maxInFlight = Math.max(maxInFlight, inFlight)
          requests.push({
            url,
            answer: (status) => {
              inFlight--
              resolve(new Response(status === 200 ? 'jpeg' : null, { status }))
            },
          })
        }),
    ),
  )
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

async function settle(ms = 0) {
  await vi.advanceTimersByTimeAsync(ms)
}

describe('createFrameLoader', () => {
  it('runs only a few requests at once and paces their start', async () => {
    const got: string[] = []
    const loader = createFrameLoader((id) => got.push(id), { parallel: 3, gapMs: 50 })
    for (let i = 0; i < 10; i++) loader.want(`pc${i}`, `/f/${i}`)
    await settle(0)
    expect(requests).toHaveLength(1) // the next ones start 50 ms apart
    await settle(200)
    expect(requests).toHaveLength(3)
    expect(maxInFlight).toBe(3)

    while (got.length < 10) {
      const open = requests.splice(0, requests.length)
      open.forEach((r) => r.answer(200))
      await settle(200)
    }
    expect(maxInFlight).toBe(3)
    expect(got.sort()).toEqual([...Array(10).keys()].map((i) => `pc${i}`).sort())
  })

  it('asks again for a picture the proxy refused', async () => {
    const got: string[] = []
    const loader = createFrameLoader((id) => got.push(id), { retryMs: 1000 })
    loader.want('pc1', '/f/1')
    await settle(0)
    requests.shift()!.answer(429)
    await settle(999)
    expect(requests).toHaveLength(0)
    await settle(1)
    expect(requests.map((r) => r.url)).toEqual(['/f/1'])
    requests.shift()!.answer(200)
    await settle(0)
    expect(got).toEqual(['pc1'])
  })

  it('does not ask again for a picture that is gone or replaced', async () => {
    const got: string[] = []
    const loader = createFrameLoader((id) => got.push(id), { retryMs: 1000, gapMs: 0 })
    loader.want('pc1', '/f/1')
    await settle(0)
    requests.shift()!.answer(404) // the PC sends no picture any more
    loader.want('pc2', '/f/2a')
    await settle(0)
    requests.shift()!.answer(502)
    loader.want('pc2', '/f/2b') // a newer picture: the failed one is not asked for again
    await settle(5000)
    expect(requests.map((r) => r.url)).toEqual(['/f/2b'])
  })

  it('keeps only the newest picture of a PC in the queue', async () => {
    const loader = createFrameLoader(() => {}, { parallel: 1, gapMs: 0 })
    loader.want('pc1', '/f/1a')
    await settle(0)
    loader.want('pc2', '/f/2a')
    loader.want('pc2', '/f/2b')
    requests.shift()!.answer(200)
    await settle(0)
    expect(requests.map((r) => r.url)).toEqual(['/f/2b'])
  })

  it('drops everything after clear()', async () => {
    const got: string[] = []
    const loader = createFrameLoader((id) => got.push(id), { parallel: 1, gapMs: 0 })
    loader.want('pc1', '/f/1')
    loader.want('pc2', '/f/2')
    await settle(0)
    loader.clear()
    requests.shift()!.answer(200)
    await settle(5000)
    expect(got).toEqual([])
    expect(requests).toHaveLength(0)
  })
})
