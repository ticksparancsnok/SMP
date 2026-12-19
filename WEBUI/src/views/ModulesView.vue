<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { ApiError, api, errorText } from '../api/client'
import type { components } from '../api/schema'
import Modal from '../components/Modal.vue'
import { t, tOr } from '../i18n'
import { loadSession, session } from '../session'

type Feature = components['schemas']['FeatureOut']
type FeatureToggled = components['schemas']['FeatureToggleOut']

interface DomainCounts {
  will_join?: number
  will_leave?: number
  too_old?: number
}
// The switch the admin just clicked, waiting for their confirmation in a dialog.
interface Pending {
  feature: Feature
  enabled: boolean
  domain?: DomainCounts // only for the Domain feature: what the dry run said
}

const features = ref<Feature[]>([])
const loaded = ref(false)
const error = ref('')
const busy = ref(false)
const pending = ref<Pending | null>(null)
const dialogError = ref('')

async function load() {
  try {
    features.value = await api.get<Feature[]>('/modules/features')
  } catch (e) {
    error.value = errorText(e)
  } finally {
    loaded.value = true
  }
}
onMounted(load)

// Every session load (App's refresh on focus / every minute, and our own switch) replaces session.modules: read the
// list again then. What it shows can change without the enabled modules changing (a feature becoming available when
// the domain controller turns healthy; a switch made in another tab or by another admin). Quietly: a failed read
// keeps what is shown.
watch(
  () => session.modules,
  async () => {
    try {
      features.value = await api.get<Feature[]>('/modules/features')
    } catch {
      /* next refresh */
    }
  },
)

const put = (feature: string, enabled: boolean, dry_run: boolean) =>
  api.put<FeatureToggled>(`/modules/features/${feature}`, { enabled, dry_run })

/** errorText, with the module names of module.requires turned into feature titles (module.required_by already
 *  carries feature names). */
function failText(e: unknown): string {
  if (e instanceof ApiError && e.code === 'module.requires' && e.params.requires != null) {
    const mods = String(e.params.requires).split(',')
    return errorText(new ApiError(e.status, e.detail, e.code, { ...e.params, requires: titles(moduleFeatures(mods)).join(',') }))
  }
  if (e instanceof ApiError && e.code === 'module.required_by' && e.params.required_by != null) {
    const fs = String(e.params.required_by).split(',')
    return errorText(new ApiError(e.status, e.detail, e.code, { ...e.params, required_by: titles(fs).join(',') }))
  }
  return errorText(e)
}

/** The checkbox was clicked. It only shows the server's state, so put it back until the change is confirmed. */
async function ask(f: Feature, ev: Event) {
  ;(ev.target as HTMLInputElement).checked = f.enabled
  const enabled = !f.enabled
  error.value = ''
  dialogError.value = ''
  if (f.feature === 'domain') {
    // Either direction changes every PC of the school: show the counts first.
    busy.value = true
    try {
      const r = await put(f.feature, enabled, true)
      pending.value = { feature: f, enabled, domain: (r.details?.domain ?? {}) as DomainCounts }
    } catch (e) {
      error.value = failText(e)
    } finally {
      busy.value = false
    }
  } else if (enabled) {
    await apply({ feature: f, enabled })
  } else {
    pending.value = { feature: f, enabled }
  }
}

async function apply(p: Pending) {
  busy.value = true
  dialogError.value = ''
  try {
    const r = await put(p.feature.feature, p.enabled, false)
    const i = features.value.findIndex((x) => x.feature === r.feature)
    if (i >= 0) features.value[i] = r
    pending.value = null
    await loadSession() // nav, settings and the policy editor follow the switch
  } catch (e) {
    // inside the dialog when there is one, so the error isn't hidden behind it
    if (pending.value) dialogError.value = failText(e)
    else error.value = failText(e)
  } finally {
    busy.value = false
  }
}

const title = (f: Feature) => tOr(`modules.feature.${f.feature}`, f.feature)
// Domain with an external DC: locked on purpose, not a problem to show in red (see domainjoin feature_available).
const externalDc = (f: Feature) => f.feature === 'domain' && !f.available && !!f.reason?.includes('external')
const titles = (list: string[]) => list.map((n) => tOr(`modules.feature.${n}`, n))
const names = (list: string[]) => titles(list).join(', ')
const requiredBy = (f: Feature) => f.required_by ?? []
const missing = (f: Feature) => f.requires_missing ?? []
// requires_missing holds module names: show the title of the feature each one belongs to.
const moduleFeatures = (mods: string[]) => [...new Set(mods.map((m) => features.value.find((x) => x.modules.includes(m))?.feature ?? m))]
const missingTitles = (f: Feature) => names(moduleFeatures(missing(f)))
// Locked: can't switch on while unavailable. Off stays possible (the server decides: a school whose DC files are gone
// can still make the PCs leave), except for Domain with an external DC, where hand-joined PCs would leave.
const locked = (f: Feature) => (!f.available && (!f.enabled || externalDc(f))) || (f.enabled && !!requiredBy(f).length)
const counts = (n: number | undefined) => (n === undefined ? t('modules.domain.unknown') : String(n))
</script>

<template>
  <div class="page-head">
    <h1>{{ t('nav./modules') }}</h1>
    <p>{{ t('modules.subtitle') }}</p>
  </div>

  <div v-if="error" class="alert err">{{ error }}</div>
  <p v-if="loaded && !features.length && !error" class="muted">{{ t('modules.none') }}</p>

  <div class="grid">
    <section v-for="f in features" :key="f.feature" class="card stack">
      <div class="spread">
        <h2>{{ title(f) }}</h2>
        <label class="check">
          <input
            type="checkbox"
            role="switch"
            :checked="f.enabled"
            :disabled="busy || locked(f)"
            :aria-label="title(f)"
            @change="ask(f, $event)"
          />
          <span :class="['badge', f.enabled ? 'ok' : 'closed']">{{ f.enabled ? t('modules.on') : t('modules.off') }}</span>
        </label>
      </div>
      <p v-if="externalDc(f)" class="muted small">{{ t('modules.domain.external') }}</p>
      <p v-else-if="!f.available" class="alert err">
        <template v-if="missing(f).length">{{ t('modules.requires_missing', { features: missingTitles(f) }) }}</template>
        <template v-else>{{ f.feature === 'domain' ? t('modules.domain.unavailable') : f.reason || t('modules.unavailable') }}</template>
      </p>
      <p v-if="f.enabled && requiredBy(f).length" class="muted small">{{ t('modules.required_by', { features: names(requiredBy(f)) }) }}</p>
      <p class="small"><strong>{{ t('modules.off_means') }}</strong> {{ tOr(`modules.off.${f.feature}`, '') }}</p>
      <p v-if="f.feature === 'domain'" class="small"><strong>{{ t('modules.on_means') }}</strong> {{ t('modules.on.domain') }}</p>
    </section>
  </div>

  <Modal v-if="pending" :title="title(pending.feature)" @close="pending = null">
    <div class="stack">
      <div v-if="dialogError" class="alert err">{{ dialogError }}</div>
      <template v-if="pending.feature.feature === 'domain'">
        <p>{{ pending.enabled ? t('modules.domain.warn_on') : t('modules.domain.warn_off') }}</p>
        <ul>
          <li v-if="pending.enabled">{{ t('modules.domain.will_join', { n: counts(pending.domain?.will_join) }) }}</li>
          <li v-else>{{ t('modules.domain.will_leave', { n: counts(pending.domain?.will_leave) }) }}</li>
          <li v-if="!pending.enabled">{{ t('modules.domain.too_old', { n: counts(pending.domain?.too_old) }) }}</li>
          <li>{{ t('modules.domain.restart') }}</li>
          <li>{{ t('modules.domain.local_only') }}</li>
          <li>{{ t('modules.domain.no_accounts') }}</li>
        </ul>
      </template>
      <template v-else>
        <p>{{ t('modules.confirm_off', { name: title(pending.feature) }) }}</p>
        <p class="small">{{ tOr(`modules.off.${pending.feature.feature}`, '') }}</p>
      </template>
      <div class="modal-foot">
        <button type="button" class="ghost" @click="pending = null">{{ t('common.cancel') }}</button>
        <button type="button" :class="{ danger: !pending.enabled }" :disabled="busy" @click="apply(pending)">
          {{ pending.enabled ? t('modules.switch_on') : t('modules.switch_off') }}
        </button>
      </div>
    </div>
  </Modal>
</template>

<style scoped>
/* the card's gap spaces the paragraphs; their own margins would add to it (a gap under the title) */
.card > p {
  margin: 0;
}
</style>
