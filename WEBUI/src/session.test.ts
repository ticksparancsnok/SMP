// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Signing out: a delete still in its Undo time is sent, and answered, before the session ends.
import { afterEach, expect, it, vi } from 'vitest'

const calls = vi.hoisted(() => [] as string[])
vi.mock('./api/client', () => ({
  api: {
    post: vi.fn(async (path: string) => void calls.push(`POST ${path}`)),
  },
  ApiError: class extends Error {},
  errorText: (e: unknown) => String(e),
}))

import { toasts, undoable } from './notify'
import { logout } from './session'

afterEach(() => {
  calls.length = 0
  toasts.splice(0)
})

it('waits for a pending delete before it signs out', async () => {
  let answer = () => {}
  const commit = () => {
    calls.push('DELETE sent')
    return new Promise<void>((resolve) => {
      answer = () => {
        calls.push('DELETE answered')
        resolve()
      }
    })
  }
  undoable('gone', { hide() {}, restore() {}, commit })
  const out = logout()
  await new Promise((r) => setTimeout(r))
  expect(calls).toEqual(['DELETE sent'])
  answer()
  await out
  expect(calls).toEqual(['DELETE sent', 'DELETE answered', 'POST /auth/logout'])
})

it('signs out also when the pending delete fails', async () => {
  const restore = vi.fn()
  undoable('gone', { hide() {}, restore, commit: () => Promise.reject(new Error('no')) })
  await logout()
  expect(restore).toHaveBeenCalledOnce()
  expect(calls).toEqual(['POST /auth/logout'])
})

it('does not wait for ever for a delete that is never answered', async () => {
  vi.useFakeTimers()
  try {
    undoable('gone', { hide() {}, restore() {}, commit: () => new Promise(() => {}) })
    const out = logout()
    await vi.advanceTimersByTimeAsync(5000)
    await out
    expect(calls).toEqual(['POST /auth/logout'])
  } finally {
    vi.useRealTimers()
  }
})
