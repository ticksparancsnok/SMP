// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Texts the server sends by key (error codes, audit actions, remote-control end reasons,
// dashboard counts) are translated in both languages.
import { afterEach, describe, expect, it } from 'vitest'
import { locale, t, tOr } from '.'
import en from './en'
import hu from './hu'

afterEach(() => {
  locale.value = 'hu'
})

const SERVER_KEYS = [
  'code.core.device.retiring',
  'classroom.remote_reason.classroom.remote_monitoring_switched_off', // the end reason "monitoring switched off"
  'audit.action.core.unit.rename',
  'audit.action.domainjoin.retry_leave',
  'audit.action.agent.device.update',
  'audit.action.classroom.action.wake',
  'audit.action.core.user.export',
  'audit.action.core.user.credentials_export',
  'code.rooms.name_taken',
  'code.groups.name_taken',
  'code.users.import_group_ambiguous',
  'code.files.storage_unavailable',
  'widget.core.attention',
  'attention.offline',
  'setup.rooms',
]

describe('translations of server keys', () => {
  it.each(SERVER_KEYS)('%s', (key) => {
    expect(key in en && key in hu).toBe(true)
    expect(tOr(key, '')).not.toBe('')
  })

  it('names the project as NOTICE asks', () => {
    for (const lang of ['hu', 'en'] as const) {
      locale.value = lang
      expect(t('login.subtitle')).toContain('School Management Project')
    }
  })

  it('counts every role on the users card', () => {
    locale.value = 'en'
    const hint = t('widget.core.users.hint', { admin: 1, unit_manager: 2, manager: 1, teacher: 3 })
    expect(hint).toBe('1 admin · 2 school managers · 1 manager · 3 teachers')
    locale.value = 'hu'
    expect(t('widget.core.users.hint', { unit_manager: 2, manager: 1 })).toBe('2 iskolavezető · 1 épületvezető')
  })
})
