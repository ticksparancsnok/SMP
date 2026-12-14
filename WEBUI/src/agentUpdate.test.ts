// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// A PC that stopped trying an agent update says so, instead of showing "→ version" for ever.
import { afterEach, describe, expect, it } from 'vitest'
import { agentUpdateBadge, agentUpdateLabel, agentUpdateTitle } from './agentUpdate'
import { locale } from './i18n'

afterEach(() => {
  locale.value = 'hu'
})

const failed = (version: string, gave_up: boolean, attempts = 5) => ({
  version,
  attempts,
  gave_up,
  reason: "didn't reach the server within 300 s",
})

describe('agentUpdateBadge', () => {
  it('shows nothing for a PC on the offered version, or when nothing is offered', () => {
    expect(agentUpdateBadge({ agent_version: '1.2.0', update_failed: null }, '1.2.0')).toBeNull()
    expect(agentUpdateBadge({ agent_version: '1.1.0' }, null)).toBeNull()
    expect(agentUpdateBadge({ agent_version: null }, '1.2.0')).toBeNull()
  })

  it('shows a PC on another version as about to update', () => {
    expect(agentUpdateBadge({ agent_version: '1.1.0', update_failed: null }, '1.2.0')).toEqual({
      kind: 'updating',
      version: '1.2.0',
      failed: null,
    })
  })

  it('shows a PC that gave up on the offered build as stopped, not as updating', () => {
    const b = agentUpdateBadge({ agent_version: '1.1.0', update_failed: failed('1.2.0', true) }, '1.2.0')
    expect(b).toEqual({ kind: 'stopped', version: '1.2.0', attempts: 5, reason: failed('1.2.0', true).reason })
    // also where this page doesn't know the offer: the server keeps the report only while it offers that build
    expect(agentUpdateBadge({ agent_version: '1.1.0', update_failed: failed('1.2.0', true) }, null)?.kind).toBe('stopped')
  })

  it('keeps "updating" while the PC still retries, with the failures in the tooltip', () => {
    const b = agentUpdateBadge({ agent_version: '1.1.0', update_failed: failed('1.2.0', false, 2) }, '1.2.0')
    expect(b).toEqual({ kind: 'updating', version: '1.2.0', failed: { attempts: 2, reason: failed('1.2.0', false).reason } })
    // a failure of another version than the one offered now is no news about this one
    const other = agentUpdateBadge({ agent_version: '1.1.0', update_failed: failed('1.1.5', false, 2) }, '1.2.0')
    expect(other).toEqual({ kind: 'updating', version: '1.2.0', failed: null })
  })
})

describe('agentUpdateLabel and agentUpdateTitle', () => {
  it('name the version, the failures and the reason', () => {
    locale.value = 'en'
    const stopped = agentUpdateBadge({ agent_version: '1.1.0', update_failed: failed('1.2.0', true) }, '1.2.0')!
    expect(agentUpdateLabel(stopped)).toBe('Update stopped')
    const title = agentUpdateTitle(stopped)
    expect(title).toContain('1.2.0')
    expect(title).toContain('5 times')
    expect(title).toContain("didn't reach the server")

    const retrying = agentUpdateBadge({ agent_version: '1.1.0', update_failed: failed('1.2.0', false, 2) }, '1.2.0')!
    expect(agentUpdateLabel(retrying)).toBe('→ 1.2.0')
    expect(agentUpdateTitle(retrying)).toContain('2 time(s)')

    const updating = agentUpdateBadge({ agent_version: '1.1.0' }, '1.2.0')!
    expect(agentUpdateTitle(updating)).toContain('installs it by itself')
  })

  it('are translated', () => {
    locale.value = 'hu'
    const stopped = agentUpdateBadge({ agent_version: '1.1.0', update_failed: failed('1.2.0', true) }, '1.2.0')!
    expect(agentUpdateLabel(stopped)).toBe('Frissítés leállt')
    expect(agentUpdateTitle(stopped)).toContain('5 alkalommal')
  })
})
