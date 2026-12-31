<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { computed, onMounted, reactive, ref, shallowRef, useId } from 'vue'
import { api, errorText } from '../api/client'
import type { components } from '../api/schema'
import type { DirectoryStatus as DirectoryStatusData, JsonSchema, Token, TokenCreated, TunnelGateway } from '../api/types'
import DateTimeField from '../components/DateTimeField.vue'
import DirectoryStatus from '../components/DirectoryStatus.vue'
import FilesStorage from '../components/FilesStorage.vue'
import LangSwitch from '../components/LangSwitch.vue'
import LockLogoSettings from '../components/LockLogoSettings.vue'
import Pager from '../components/Pager.vue'
import SchemaForm from '../components/SchemaForm.vue'
import { fmtDate, fmtRelative, fromLocalInput, moduleTitle } from '../format'
import { t, tOr } from '../i18n'
import { ask, saved } from '../notify'
import { usePage } from '../paging'
import { can, hasModule, session } from '../session'

// A module may also name its own settings permission (school managers get that, not core.settings.*).
type Mod = (typeof session.modules)[number]
const canRead = (m: Mod) => can('core.settings.read') || (!!m.settings_permission && can(m.settings_permission))
const canWrite = (m: Mod) => can('core.settings.write') || (!!m.settings_permission && can(m.settings_permission))
const withSettings = computed(() => session.modules.filter((m) => m.settings_schema && canRead(m)))

// ---------------------------------------------------------------- module settings
// The DNS block page's language is a HU/EN toggle (like the Site blocker page), not the schema's select.
const hasBlockLang = (m: Mod) => m.name === 'dns' && !!m.settings_schema?.properties?.block_page_language
function formSchema(m: Mod): JsonSchema {
  const schema = m.settings_schema!
  if (!hasBlockLang(m)) return schema
  const { block_page_language: _lang, ...properties } = schema.properties ?? {}
  return { ...schema, properties }
}
/** The settings as the server last gave them (JSON per key): Save sends only what was changed here, so it doesn't undo
 *  what someone else, or another page, changed meanwhile. */
const loaded: Record<string, Record<string, string>> = {}
const remember = (name: string, v: Record<string, unknown>) => {
  loaded[name] = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, JSON.stringify(x)]))
  values[name] = v
}
const changed = (name: string) =>
  Object.fromEntries(Object.entries(values[name] ?? {}).filter(([k, x]) => JSON.stringify(x) !== loaded[name]?.[k]))
const values = reactive<Record<string, Record<string, unknown>>>({})
const status = reactive<Record<string, { ok: boolean; text: string } | undefined>>({})

onMounted(async () => {
  for (const m of withSettings.value) {
    try {
      remember(m.name, await api.get<Record<string, unknown>>(`/modules/${m.name}/settings`))
    } catch (e) {
      status[m.name] = { ok: false, text: errorText(e) }
    }
  }
  if (can('core.tokens.manage')) loadTokens()
  if (values.agent) await loadDcApplied()
  if (hasModule('directory') && can('directory.manage')) loadEnvGroups()
  // The gateway's status is for those who read the settings (core.settings.read): nobody else sees the tunnel form.
  if (hasModule('tunnel') && can('core.settings.read')) {
    await loadGateway()
  }
})

// Read-only status of the tunnel gateway, shown with the tunnel settings (absent when unreachable).
const gateway = ref<TunnelGateway | null>(null)
const loadGateway = async () => {
  gateway.value = await api.get<TunnelGateway>('/tunnel/gateway').catch(() => null)
}
// The gateway's real ports as the text of a warning or the status line shows them.
const gatewayPorts = computed(() => ({
  lan: gateway.value?.ports?.lan ?? '?',
  public_udp: gateway.value?.ports?.public_udp ?? t('settings.tunnel.gateway_ports_none'),
}))

// What the four endpoint/port settings are while empty, as a read-only line under each field.
const tunnelHints = computed<Record<string, string>>(() => {
  const auto = gateway.value?.auto
  if (!auto) return {}
  const out: Record<string, string> = {}
  for (const key of ['endpoint_lan', 'endpoint_public', 'port', 'public_port'] as const) {
    const a = auto[key]
    out[key] =
      a.value === null || a.value === undefined
        ? t(`settings.tunnel.auto_none.${key}`)
        : t('settings.tunnel.auto', { value: a.value, source: tOr(`settings.tunnel.auto_source.${a.source}`, a.source ?? '') })
  }
  return out
})

// The groups of .env that an empty student/staff group field falls back to (external domain controller), as a read-only
// line under the field while it is empty. They come with the directory status, so they need directory.manage.
const envGroups = ref<DirectoryStatusData['env_groups'] | null>(null)
const loadEnvGroups = async () => {
  envGroups.value = (await api.get<DirectoryStatusData>('/directory/status').catch(() => null))?.env_groups ?? null
}
const directoryHints = computed<Record<string, string>>(() => {
  const out: Record<string, string> = {}
  for (const [key, env] of [['external_student_group', envGroups.value?.student], ['external_staff_group', envGroups.value?.staff]] as const) {
    if (env && !values.directory?.[key]) out[key] = t('settings.directory.env_in_effect', { value: env })
  }
  return out
})

// Whether the school's domain controller applied "Repair the agent at boot" (a DC only answers from this version on).
const dcApplied = ref<components['schemas']['DcSettingsOut'] | null>(null)
const loadDcApplied = async () => {
  dcApplied.value = await api.get<components['schemas']['DcSettingsOut']>('/agent/dc-settings').catch(() => null)
}
const dcNotApplied = computed(() => {
  const dc = dcApplied.value
  return !!dc?.dc && dc.applied !== values.agent?.repair_agent_at_boot
})

// Bumped when the directory settings were saved, so its status block looks again.
const directoryReload = ref(0)

async function saveSettings(name: string) {
  status[name] = undefined
  try {
    remember(name, await api.put<Record<string, unknown>>(`/modules/${name}/settings`, changed(name)))
    saved()
    if (name === 'directory') directoryReload.value++
    if (name === 'tunnel') await loadGateway()
    if (name === 'agent') await loadDcApplied()
  } catch (e) {
    status[name] = { ok: false, text: errorText(e) }
  }
}

// ---------------------------------------------------------------- API tokens
const tokens = shallowRef<Token[]>([])
const tokenPage = usePage(tokens, { key: 'tokens' })
const tokenForm = reactive({ name: '', permissions: [] as string[], expires_at: '' })
const tokenError = ref('')
const created = ref<TokenCreated | null>(null)
const uid = useId()

async function loadTokens() {
  try {
    tokens.value = await api.get<Token[]>('/tokens')
  } catch (e) {
    tokenError.value = errorText(e)
  }
}

async function createToken() {
  tokenError.value = ''
  try {
    created.value = await api.post<TokenCreated>('/tokens', {
      name: tokenForm.name,
      permissions: tokenForm.permissions,
      expires_at: fromLocalInput(tokenForm.expires_at),
    })
    Object.assign(tokenForm, { name: '', permissions: [], expires_at: '' })
    loadTokens()
  } catch (e) {
    tokenError.value = errorText(e)
  }
}

async function revoke(token: Token) {
  if (!(await ask(t('tokens.confirm_revoke', { name: token.name }), { danger: true }))) return
  try {
    await api.del(`/tokens/${token.id}`)
    loadTokens()
  } catch (e) {
    tokenError.value = errorText(e)
  }
}
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./settings') }}</h1>
    <p>{{ t('settings.subtitle') }}</p>
  </div>

  <p v-if="!withSettings.length && !can('core.tokens.manage')" class="muted">{{ t('settings.nothing') }}</p>

  <!-- each card as tall as its own fields (a mosaic), not stretched to the tallest card in its row -->
  <div class="grid" style="align-items: start">
    <form v-for="m in withSettings" :key="m.name" class="card stack" @submit.prevent="saveSettings(m.name)">
      <h2>{{ moduleTitle(m) }} <span class="badge mono">{{ m.name }}</span></h2>
      <div v-if="status[m.name]" class="alert" :class="status[m.name]!.ok ? 'ok' : 'err'">{{ status[m.name]!.text }}</div>
      <div v-if="m.name === 'tunnel' && gateway?.problem" class="alert" :class="gateway.problem === 'no_gateway' ? 'warn' : 'err'">{{ tOr(`settings.tunnel.problem.${gateway.problem}`, gateway.problem) }}</div>
      <template v-if="m.name === 'tunnel' && gateway">
        <div v-for="w in gateway.warnings" :key="w" class="alert warn">{{ tOr(`settings.tunnel.warning.${w}`, w, gatewayPorts) }}</div>
      </template>
      <SchemaForm v-if="values[m.name]" v-model="values[m.name]!" :schema="formSchema(m)" :disabled="!canWrite(m)" :i18n-prefix="`settings.${m.name}`" :hints="m.name === 'tunnel' ? tunnelHints : m.name === 'directory' ? directoryHints : undefined" />
      <div v-if="m.name === 'agent' && dcNotApplied" class="alert warn">{{ t('settings.agent.dc_not_applied') }}</div>
      <div v-if="hasBlockLang(m) && values[m.name]" class="field">
        <span class="muted small">{{ t('settings.dns.block_page_language') }}</span>
        <div>
          <LangSwitch
            :model-value="(values[m.name]!.block_page_language as 'hu' | 'en' | undefined) ?? 'hu'"
            @update:model-value="values[m.name]!.block_page_language = $event"
            :disabled="!canWrite(m)"
            :label="t('settings.dns.block_page_language')"
          />
        </div>
        <span class="muted small">{{ t('settings.dns.block_page_language.help') }}</span>
      </div>
      <div v-if="canWrite(m)"><button>{{ t('common.save') }}</button></div>
      <!-- not a setting field: its own upload, saved at once (the buttons don't submit this form) -->
      <LockLogoSettings v-if="m.name === 'classroom'" :disabled="!canWrite(m)" />
      <DirectoryStatus v-if="m.name === 'directory' && can('directory.manage')" :reload="directoryReload" />
      <FilesStorage v-if="m.name === 'files' && can('core.settings.read')" />
      <div v-if="m.name === 'tunnel' && gateway && gateway.problem !== 'no_gateway'" class="stack">
        <h3>{{ t('settings.tunnel.gateway') }}</h3>
        <div class="small">
          {{ t('settings.tunnel.gateway_key') }}:
          <span v-if="gateway.gateway_public_key" class="mono">{{ gateway.gateway_public_key }}</span>
          <span v-else class="muted">{{ t('settings.tunnel.gateway_no_key') }}</span>
        </div>
        <div v-if="gateway.ports" class="small">
          {{ t('settings.tunnel.gateway_ports', gatewayPorts) }}
          <span v-if="gateway.ports.route" class="muted">({{ tOr(`settings.tunnel.route.${gateway.ports.route}`, gateway.ports.route) }})</span>
        </div>
        <div class="small">
          {{ t('settings.tunnel.gateway_peers', { connected: gateway.peers_with_handshake, total: gateway.peers_total }) }}
        </div>
      </div>
    </form>
  </div>

  <div v-if="can('core.tokens.manage')" class="card">
    <h2>{{ t('tokens.title') }}</h2>
    <p class="muted small">
      {{ t('tokens.intro_before') }} <code class="mono">Authorization: Bearer …</code>.
      {{ t('tokens.intro_after') }}
    </p>
    <div v-if="tokenError" class="alert err">{{ tokenError }}</div>
    <div v-if="created" class="alert ok">
      {{ t('tokens.created') }}<br />
      <span class="mono">{{ created.token }}</span>
      <button class="ghost small" style="margin-left: 8px" @click="created = null">{{ t('common.ok') }}</button>
    </div>

    <div class="table-wrap">
      <table class="stack">
        <thead>
          <tr>
            <th>{{ t('common.name') }}</th>
            <th>{{ t('common.permissions') }}</th>
            <th>{{ t('tokens.created_at') }}</th>
            <th>{{ t('tokens.last_used') }}</th>
            <th>{{ t('common.expires') }}</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="tok in tokenPage.rows" :key="tok.id">
            <td :data-label="t('common.name')">
              <strong>{{ tok.name }}</strong><br /><span class="mono muted small">{{ tok.prefix }}…</span>
            </td>
            <td :data-label="t('common.permissions')"><div class="chips">
              <span v-for="p in tok.permissions" :key="p" class="badge mono">{{ p }}</span>
            </div></td>
            <td class="small" :data-label="t('tokens.created_at')">{{ fmtDate(tok.created_at) }}</td>
            <td class="small" :data-label="t('tokens.last_used')">{{ fmtRelative(tok.last_used_at) }}</td>
            <td class="small" :data-label="t('common.expires')">{{ fmtDate(tok.expires_at) }}</td>
            <td class="actions">
              <span v-if="tok.revoked_at" class="badge closed">{{ t('tokens.revoked') }}</span>
              <button v-else class="danger small" @click="revoke(tok)">{{ t('tokens.revoke') }}</button>
            </td>
          </tr>
          <tr v-if="!tokens.length">
            <td colspan="6" class="empty">{{ t('tokens.empty') }}</td>
          </tr>
        </tbody>
      </table>
      <Pager v-model:offset="tokenPage.offset" v-model:limit="tokenPage.limit" :total="tokenPage.total" />
    </div>

    <form class="stack" style="margin-top: 16px" @submit.prevent="createToken">
      <h3>{{ t('tokens.new') }}</h3>
      <div class="row">
        <div class="field">
          <label :for="`${uid}-name`">{{ t('common.name') }}</label>
          <input :id="`${uid}-name`" v-model="tokenForm.name" required maxlength="50" :placeholder="t('tokens.name_placeholder')" />
        </div>
        <div class="field">
          <label :for="`${uid}-expiry`">{{ t('tokens.expiry') }}</label>
          <DateTimeField :id="`${uid}-expiry`" v-model="tokenForm.expires_at" type="datetime-local" />
        </div>
      </div>
      <div class="check-list">
        <template v-for="m in session.modules" :key="m.name">
          <div v-if="m.permissions.length" class="nav-group" style="padding-left: 0">{{ moduleTitle(m) }}</div>
          <label v-for="p in m.permissions" :key="p.code" class="check" style="padding: 2px 0">
            <input v-model="tokenForm.permissions" type="checkbox" :value="p.code" />
            <span><span class="mono small">{{ p.code }}</span> <span class="muted small">– {{ tOr(`perm.${p.code}`, p.description) }}</span></span>
          </label>
        </template>
      </div>
      <div><button :disabled="!tokenForm.permissions.length">{{ t('tokens.create') }}</button></div>
    </form>
  </div>
</template>
