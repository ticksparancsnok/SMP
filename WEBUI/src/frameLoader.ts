// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Loads the classroom thumbnails a few at a time. A room of 60 PCs must not ask for 60
// pictures at once: the proxy limits requests per address (all staff behind the school's
// NAT share it), and the pictures it refused stayed blank. Here at most `parallel`
// requests run, new ones start at least `gapMs` apart, and a refused or failed picture
// is asked for again after `retryMs` (a few times). A tile keeps its last picture until
// the new one has arrived. Only the newest picture of each PC waits in the queue, so a
// slow connection gets fewer pictures, never a growing backlog.
import { BACKGROUND_HEADER } from './api/client'

export interface FrameLoaderOptions {
  parallel?: number
  gapMs?: number
  retryMs?: number
  retries?: number
}

export interface FrameLoader {
  /** Fetch `url` as the newest picture of `id` (replaces one still waiting for it). */
  want(id: string, url: string): void
  /** Forget everything: nothing waiting or in flight reaches `onFrame` any more. */
  clear(): void
}

export function createFrameLoader(
  onFrame: (id: string, blob: Blob) => void,
  { parallel = 4, gapMs = 60, retryMs = 1500, retries = 3 }: FrameLoaderOptions = {},
): FrameLoader {
  const pending = new Map<string, { url: string; tries: number }>() // in queue order
  const busy = new Set<string>()
  const latest = new Map<string, string>() // id -> the newest URL asked for
  const timers = new Set<number>()
  let generation = 0
  let lastStart = -Infinity
  let pumpTimer: number | undefined

  function later(fn: () => void, ms: number): number {
    const id = window.setTimeout(() => {
      timers.delete(id)
      fn()
    }, ms)
    timers.add(id)
    return id
  }

  function pump() {
    if (pumpTimer !== undefined) return // a paced start is already planned
    while (busy.size < parallel) {
      const next = [...pending.keys()].find((id) => !busy.has(id))
      if (next === undefined) return
      const wait = lastStart + gapMs - Date.now()
      if (wait > 0) {
        pumpTimer = later(() => {
          pumpTimer = undefined
          pump()
        }, wait)
        return
      }
      const job = pending.get(next)!
      pending.delete(next)
      lastStart = Date.now()
      void load(next, job.url, job.tries)
    }
  }

  async function load(id: string, url: string, tries: number) {
    const mine = generation
    busy.add(id)
    let retry = false
    try {
      // a picture is never someone using the page: it doesn't keep an idle session alive
      const res = await fetch(url, {
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { [BACKGROUND_HEADER]: '1' },
      })
      if (res.ok) {
        const blob = await res.blob()
        if (mine === generation) onFrame(id, blob)
      } else {
        // 404: the PC sends no picture any more (the next keep-alive says so); 401/403: the
        // keep-alive handles it. Anything else (429 from the proxy, 502 while restarting) passes.
        retry = ![401, 403, 404].includes(res.status)
      }
    } catch {
      retry = true // network error
    } finally {
      if (mine === generation) busy.delete(id)
    }
    if (mine !== generation) return
    if (retry && tries < retries)
      later(() => {
        if (mine === generation && !pending.has(id) && latest.get(id) === url) {
          pending.set(id, { url, tries: tries + 1 })
          pump()
        }
      }, retryMs)
    pump()
  }

  return {
    want(id, url) {
      latest.set(id, url)
      pending.delete(id) // to the end of the queue: the others waited longer
      pending.set(id, { url, tries: 0 })
      pump()
    },
    clear() {
      generation++
      pending.clear()
      latest.clear()
      busy.clear()
      for (const timer of timers) window.clearTimeout(timer)
      timers.clear()
      pumpTimer = undefined
    },
  }
}
