// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// The agent-update badge of a device on the Devices page. A PC on another version than
// the one SMP offers updates itself within minutes ("→ 1.2.0"), unless the new version
// kept failing to come up there: after a few failures in a row the PC goes back to its
// version and stops trying that build (agent core/update.rs). Its heartbeat reports that
// (DeviceOut.update_failed, kept by the server only while it offers that build), and the
// badge then says so, instead of showing the PC as about to update for ever.
import type { Device } from './api/types'
import { t } from './i18n'

export type AgentUpdateBadge =
  /** gave up on the offered build: only another build, or withdrawing and re-offering it, starts it again */
  | { kind: 'stopped'; version: string; attempts: number; reason: string }
  /** about to update; `failed`: the offered version failed before and is tried again after a pause */
  | { kind: 'updating'; version: string; failed: { attempts: number; reason: string } | null }

/** `offered`: the agent version SMP offers (null: none, or not known to this page). */
export function agentUpdateBadge(
  d: Pick<Device, 'agent_version' | 'update_failed'>,
  offered: string | null | undefined,
): AgentUpdateBadge | null {
  const failed = d.update_failed ?? null
  if (failed?.gave_up) {
    return { kind: 'stopped', version: failed.version, attempts: failed.attempts, reason: failed.reason }
  }
  if (!offered || !d.agent_version || d.agent_version === offered) return null
  const before = failed && failed.version === offered ? { attempts: failed.attempts, reason: failed.reason } : null
  return { kind: 'updating', version: offered, failed: before }
}

export function agentUpdateLabel(b: AgentUpdateBadge): string {
  return b.kind === 'stopped' ? t('devices.agent_update_stopped') : t('devices.agent_updating', { version: b.version })
}

export function agentUpdateTitle(b: AgentUpdateBadge): string {
  const reason = (r: string) => r || '?'
  if (b.kind === 'stopped') {
    return t('devices.agent_update_stopped_title', { version: b.version, attempts: b.attempts, reason: reason(b.reason) })
  }
  if (b.failed) {
    return t('devices.agent_updating_failed_title', {
      version: b.version,
      attempts: b.failed.attempts,
      reason: reason(b.failed.reason),
    })
  }
  return t('devices.agent_updating_title', { version: b.version })
}
