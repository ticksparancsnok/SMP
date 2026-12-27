<!--
  Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
  License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
  Attribution required in modified versions: see NOTICE
-->
<script setup lang="ts">
// My files (cloud folders, issue #58): the user's own folder on the server, which the agent also keeps in
// Documents\SMP on the school's PCs. Browse, upload (button or drag and drop, with progress), download,
// rename/move, delete, new folder. Server side: server/smp/modules/files/api.py (always the caller's own folder).
// Every change names the version it replaces (base: its sha256, or "new"), so a change made meanwhile elsewhere
// (a PC) is never overwritten unasked: 409 files.conflict, and the user chooses.
import { computed, markRaw, onMounted, reactive, ref, shallowRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, ApiError, errorText } from '../api/client'
import type { FileEntry, FileTree } from '../api/types'
import Modal from '../components/Modal.vue'
import { allFolders, freeName, isWithin, joinPath, listFolder, nameOf, nameProblem, parentOf, pathKey } from '../files'
import { fmtBytes, fmtDate } from '../format'
import { intlLocale, t, tOr } from '../i18n'
import { ask, saved } from '../notify'

const route = useRoute()
const router = useRouter()

const tree = shallowRef<FileTree | null>(null)
const loaded = ref(false)
const error = ref('')

async function load() {
  try {
    tree.value = await api.get<FileTree>('/files/tree')
    error.value = ''
  } catch (e) {
    error.value = errorText(e)
  } finally {
    loaded.value = true
  }
}
onMounted(load)

// ---------------------------------------------------------------- the folder shown

/** The folder shown ("" is the top), in the address (?dir=) so Back and a reload keep it. */
const dir = computed(() => {
  const d = route.query.dir
  return typeof d === 'string' ? d.replace(/^\/+|\/+$/g, '') : ''
})
function open(path: string) {
  router.push({ query: { ...route.query, dir: path || undefined } })
}

const entries = computed(() => tree.value?.entries ?? [])
const folders = computed(() => allFolders(entries.value))
const collator = computed(() => new Intl.Collator(intlLocale(), { numeric: true, sensitivity: 'base' }))
const listing = computed(() => listFolder(entries.value, dir.value, collator.value.compare))
const crumbs = computed(() => {
  const parts = dir.value ? dir.value.split('/') : []
  return parts.map((name, i) => ({ name, path: parts.slice(0, i + 1).join('/') }))
})
/** The live entry of a path (whatever its letter case). */
const entryAt = (path: string) => entries.value.find((e) => pathKey(e.path) === pathKey(path))
const isFolder = (path: string) => folders.value.has(pathKey(path))

const usage = computed(() => {
  const tr = tree.value
  if (!tr) return null
  const share = tr.quota_bytes > 0 ? Math.min(tr.used_bytes / tr.quota_bytes, 1) : 0
  return { used: fmtBytes(tr.used_bytes), quota: fmtBytes(tr.quota_bytes), percent: Math.round(share * 100), share }
})

const downloadUrl = (path: string) => `/api/v1/files/content?${new URLSearchParams({ path })}`

// ---------------------------------------------------------------- uploads

type UploadState = 'waiting' | 'uploading' | 'done' | 'failed' | 'ask'
interface Upload {
  id: number
  file: File
  /** where it goes */
  path: string
  /** the version it replaces: a sha256 or "new"; null: whatever is there when its turn comes (Replace) */
  base: string | null
  state: UploadState
  progress: number
  error: string
  /** state "ask": why (a file or folder of that name, or a change made meanwhile), and the version to replace */
  ask: 'exists' | 'folder' | 'conflict' | null
  current: string | null
}

const uploads = ref<Upload[]>([])
let nextId = 1
let running = false
const busy = computed(() => uploads.value.some((u) => u.state === 'waiting' || u.state === 'uploading'))
const fileInput = ref<HTMLInputElement | null>(null)

/** A path is taken by a file or folder in the tree, or by an upload not finished yet. */
function taken(path: string, except?: Upload): boolean {
  const key = pathKey(path)
  return (
    !!entryAt(path) ||
    isFolder(path) ||
    uploads.value.some((u) => u !== except && pathKey(u.path) === key && (u.state === 'waiting' || u.state === 'uploading' || u.state === 'ask'))
  )
}

function addFiles(files: Iterable<File>) {
  const max = tree.value?.max_file_bytes ?? Infinity
  for (const file of files) {
    const path = joinPath(dir.value, file.name)
    const u = reactive<Upload>({
      id: nextId++, file: markRaw(file), path, base: 'new', state: 'waiting', progress: 0, error: '', ask: null, current: null,
    }) as Upload
    if (file.size > max) {
      u.state = 'failed'
      u.error = tOr('code.files.too_large', '', { max_bytes: max })
    } else if (isFolder(path)) {
      u.state = 'ask'
      u.ask = 'folder'
    } else if (taken(path)) {
      u.state = 'ask'
      u.ask = 'exists'
    }
    uploads.value.push(u)
  }
  pump()
}

function onChoose(e: Event) {
  const input = e.target as HTMLInputElement
  if (input.files) addFiles([...input.files])
  input.value = '' // the same file can be chosen again
}

function replace(u: Upload) {
  // after a conflict: the version the server has now; else whatever is there when its turn comes
  u.base = u.ask === 'conflict' ? (u.current ?? 'new') : null
  u.ask = null
  u.state = 'waiting'
  pump()
}
function keepBoth(u: Upload) {
  const folder = parentOf(u.path)
  u.path = joinPath(folder, freeName(nameOf(u.path), (name) => taken(joinPath(folder, name), u)))
  u.base = 'new'
  u.ask = null
  u.state = 'waiting'
  pump()
}
function skip(u: Upload) {
  uploads.value = uploads.value.filter((x) => x !== u)
}
function clearFinished() {
  uploads.value = uploads.value.filter((u) => u.state !== 'done' && u.state !== 'failed')
}

/** One upload at a time, in order; the list is reloaded when they are all through. */
async function pump() {
  if (running) return
  running = true
  let sent = false
  try {
    for (let u = next(); u; u = next()) {
      await send(u)
      sent = true
    }
  } finally {
    running = false
  }
  if (sent) await load()
}
const next = () => uploads.value.find((u) => u.state === 'waiting')

async function send(u: Upload) {
  u.state = 'uploading'
  u.progress = 0
  const base = u.base ?? entryAt(u.path)?.sha256 ?? 'new'
  try {
    const entry = await api.uploadWithProgress<FileEntry>(
      `/files/content?${new URLSearchParams({ path: u.path, base })}`,
      u.file,
      'application/octet-stream',
      (sent) => (u.progress = sent),
      'PUT',
    )
    u.state = 'done'
    remember(entry)
  } catch (e) {
    if (e instanceof ApiError && e.code === 'files.conflict') {
      u.state = 'ask'
      u.ask = 'conflict'
      u.current = typeof e.params.current === 'string' ? e.params.current : null
    } else {
      u.state = 'failed'
      u.error = errorText(e)
    }
  }
}

/** An uploaded file into the list at once (the next upload of the same name sees it); the usage follows on reload. */
function remember(entry: FileEntry) {
  const tr = tree.value
  if (!tr) return
  const old = tr.entries.find((e) => pathKey(e.path) === pathKey(entry.path))
  tree.value = {
    ...tr,
    used_bytes: tr.used_bytes - (old?.size ?? 0) + entry.size,
    entries: [...tr.entries.filter((e) => e !== old), entry],
  }
}

function askText(u: Upload): string {
  const name = nameOf(u.path)
  if (u.ask === 'folder') return t('files.folder_exists_ask', { name })
  if (u.ask === 'conflict') return t('files.conflict_ask')
  return t('files.exists_ask', { name })
}

// drag and drop: files only (a dropped folder would arrive as an empty "file")
const dragDepth = ref(0)
const dropNote = ref('')
const hasFiles = (e: DragEvent) => !!e.dataTransfer && [...e.dataTransfer.types].includes('Files')
function onDragEnter(e: DragEvent) {
  if (hasFiles(e)) dragDepth.value++
}
function onDragLeave(e: DragEvent) {
  if (hasFiles(e)) dragDepth.value = Math.max(0, dragDepth.value - 1)
}
function onDrop(e: DragEvent) {
  dragDepth.value = 0
  const dt = e.dataTransfer
  if (!dt || !tree.value) return
  const files: File[] = []
  let skippedFolders = 0
  if (dt.items?.length) {
    for (const item of [...dt.items]) {
      if (item.kind !== 'file') continue
      if (item.webkitGetAsEntry?.()?.isDirectory) {
        skippedFolders++
        continue
      }
      const f = item.getAsFile()
      if (f) files.push(f)
    }
  } else files.push(...dt.files)
  dropNote.value = skippedFolders ? t('files.folders_not_supported') : ''
  if (files.length) addFiles(files)
}

// ---------------------------------------------------------------- new folder

const folderOpen = ref(false)
const folderName = ref('')
const folderError = ref('')

function openNewFolder() {
  folderName.value = ''
  folderError.value = ''
  folderOpen.value = true
}

async function createFolder() {
  const name = folderName.value.trim()
  const problem = nameProblem(name)
  if (problem) {
    folderError.value = tOr('code.files.bad_path', '', { reason: problem })
    return
  }
  try {
    await api.post('/files/folder', { path: joinPath(dir.value, name) })
    folderOpen.value = false
    saved()
    await load()
  } catch (e) {
    folderError.value = errorText(e)
  }
}

// ---------------------------------------------------------------- rename / move

const moving = ref<{ path: string; isFolder: boolean } | null>(null)
const moveForm = reactive({ name: '', folder: '' })
const moveError = ref('')
/** Where it can go: the top and every folder, but not a folder into itself. */
const moveTargets = computed(() => {
  const m = moving.value
  const paths = [...folders.value.values()].filter((p) => !(m?.isFolder && isWithin(p, m.path)))
  return ['', ...paths.sort(collator.value.compare)]
})
const folderLabel = (path: string) => (path ? path.split('/').join(' / ') : t('files.root'))

function openMove(path: string, folder: boolean) {
  moving.value = { path, isFolder: folder }
  moveForm.name = nameOf(path)
  moveForm.folder = parentOf(path)
  moveError.value = ''
}

async function saveMove() {
  const m = moving.value
  if (!m) return
  const name = moveForm.name.trim()
  const problem = nameProblem(name)
  if (problem) {
    moveError.value = tOr('code.files.bad_path', '', { reason: problem })
    return
  }
  const to = joinPath(moveForm.folder, name)
  if (to === m.path) {
    moving.value = null
    return
  }
  try {
    await api.post('/files/move', { from_path: m.path, to_path: to })
    moving.value = null
    saved()
    await load()
  } catch (e) {
    moveError.value = errorText(e)
  }
}

// ---------------------------------------------------------------- delete

async function removeFile(e: FileEntry) {
  if (!(await ask(t('files.confirm_delete_file', { name: nameOf(e.path) }), { danger: true }))) return
  await remove(`/files/content?${new URLSearchParams({ path: e.path, base: e.sha256 ?? 'new' })}`)
}

async function removeFolder(path: string) {
  await load() // a PC may have put more into it since this page was opened: the question names what goes now
  const count = listing.value.folders.find((f) => pathKey(f.path) === pathKey(path))?.count ?? 0
  if (!(await ask(t('files.confirm_delete_folder', { name: nameOf(path), count }), { danger: true }))) return
  await remove(`/files/folder?${new URLSearchParams({ path })}`)
}

async function remove(url: string) {
  let refused = ''
  try {
    await api.del(url)
  } catch (err) {
    refused = errorText(err)
  }
  await load()
  if (refused) error.value = refused // after the list: loading it clears the message
}
</script>

<template>
  <div
    class="files-page"
    @dragenter.prevent="onDragEnter"
    @dragover.prevent
    @dragleave="onDragLeave"
    @drop.prevent="onDrop"
  >
    <div class="page-head spread">
      <div>
        <h1>{{ t('nav./files') }}</h1>
        <p>{{ t('files.subtitle') }}</p>
      </div>
      <div v-if="tree" class="actions head-actions">
        <button class="ghost" @click="openNewFolder">{{ t('files.new_folder') }}</button>
        <button @click="fileInput?.click()">{{ t('files.upload') }}</button>
      </div>
    </div>
    <input ref="fileInput" type="file" multiple hidden @change="onChoose" />

    <p class="muted small pc-hint">💻 {{ t('files.pc_hint') }}</p>
    <div v-if="error" class="alert err">{{ error }}</div>
    <p v-if="!loaded" class="muted">{{ t('common.loading') }}</p>

    <template v-if="tree">
      <div v-if="usage" class="usage" :class="{ full: usage.share >= 0.9 }">
        <div class="usage-bar" role="progressbar" :aria-valuenow="usage.percent" aria-valuemin="0" aria-valuemax="100">
          <div class="usage-fill" :style="{ width: `${usage.percent}%` }"></div>
        </div>
        <span class="small">{{ t('files.usage', { used: usage.used, quota: usage.quota }) }} ({{ usage.percent }}%)</span>
      </div>

      <nav class="crumbs" aria-label="breadcrumb">
        <button v-if="dir" class="linkish" @click="open('')">📁 {{ t('files.root') }}</button>
        <strong v-else>📁 {{ t('files.root') }}</strong>
        <template v-for="(c, i) in crumbs" :key="c.path">
          <span class="muted">/</span>
          <strong v-if="i === crumbs.length - 1">{{ c.name }}</strong>
          <button v-else class="linkish" @click="open(c.path)">{{ c.name }}</button>
        </template>
      </nav>

      <div class="card drop" :class="{ over: dragDepth > 0 }">
        <template v-if="dragDepth > 0">{{ t('files.dropping') }}</template>
        <template v-else>
          {{ t('files.drop_hint', { max: fmtBytes(tree.max_file_bytes) }) }}
          <button class="linkish" @click="fileInput?.click()">{{ t('files.choose') }}</button>
        </template>
      </div>
      <div v-if="dropNote" class="alert warn">{{ dropNote }}</div>

      <div v-if="uploads.length" class="card uploads">
        <div class="spread">
          <h2>{{ t('files.uploads') }}</h2>
          <button v-if="!busy" class="ghost small" @click="clearFinished">{{ t('files.clear_finished') }}</button>
        </div>
        <ul>
          <li v-for="u in uploads" :key="u.id" :class="u.state">
            <div class="spread upload-head">
              <span class="upload-name">{{ nameOf(u.path) }}</span>
              <span class="muted small nowrap">{{ fmtBytes(u.file.size) }}</span>
            </div>
            <progress v-if="u.state === 'uploading'" class="import-progress" :value="u.progress" max="1"></progress>
            <span v-else-if="u.state === 'waiting'" class="muted small">{{ t('files.waiting') }}</span>
            <span v-else-if="u.state === 'done'" class="ok-text small">✓ {{ t('files.uploaded') }}</span>
            <span v-else-if="u.state === 'failed'" class="err-text small">{{ u.error }}</span>
            <div v-else-if="u.state === 'ask'" class="ask">
              <span class="small">{{ askText(u) }}</span>
              <div class="actions">
                <button v-if="u.ask !== 'folder'" class="small" @click="replace(u)">{{ t('files.replace') }}</button>
                <button class="ghost small" @click="keepBoth(u)">{{ t('files.keep_both') }}</button>
                <button class="ghost small" @click="skip(u)">{{ t('files.skip') }}</button>
              </div>
            </div>
          </li>
        </ul>
      </div>

      <div class="card table-wrap">
        <table class="stack">
          <thead>
            <tr>
              <th>{{ t('common.name') }}</th>
              <th>{{ t('files.size') }}</th>
              <th>{{ t('files.modified') }}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="f in listing.folders" :key="'d:' + f.path">
              <td :data-label="t('common.name')" class="name">
                <button class="linkish" :title="t('files.open_folder', { name: f.name })" @click="open(f.path)">📁 {{ f.name }}</button>
              </td>
              <td class="nowrap" :data-label="t('files.size')">{{ fmtBytes(f.size) }}</td>
              <td class="small nowrap" :data-label="t('files.modified')">{{ fmtDate(f.modified_at) }}</td>
              <td class="actions">
                <div class="actions">
                  <button class="ghost small" @click="openMove(f.path, true)">{{ t('files.move') }}</button>
                  <button class="danger small" @click="removeFolder(f.path)">{{ t('common.delete') }}</button>
                </div>
              </td>
            </tr>
            <tr v-for="e in listing.files" :key="'f:' + e.path">
              <td :data-label="t('common.name')" class="name">
                <a :href="downloadUrl(e.path)" download>📄 {{ nameOf(e.path) }}</a>
              </td>
              <td class="nowrap" :data-label="t('files.size')">{{ fmtBytes(e.size) }}</td>
              <td class="small nowrap" :data-label="t('files.modified')">{{ fmtDate(e.modified_at) }}</td>
              <td class="actions">
                <div class="actions">
                  <a class="button" :href="downloadUrl(e.path)" download>{{ t('files.download') }}</a>
                  <button class="ghost small" @click="openMove(e.path, false)">{{ t('files.move') }}</button>
                  <button class="danger small" @click="removeFile(e)">{{ t('common.delete') }}</button>
                </div>
              </td>
            </tr>
            <tr v-if="!listing.folders.length && !listing.files.length">
              <td colspan="4" class="empty">{{ t('files.empty') }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <Modal v-if="folderOpen" :title="t('files.new_folder')" @close="folderOpen = false">
      <form class="stack" @submit.prevent="createFolder">
        <div v-if="folderError" class="alert err">{{ folderError }}</div>
        <div class="field">
          <label for="files-folder-name">{{ t('files.folder_name') }}</label>
          <input id="files-folder-name" v-model="folderName" required maxlength="255" autofocus />
        </div>
        <div class="modal-foot">
          <button type="button" class="ghost" @click="folderOpen = false">{{ t('common.cancel') }}</button>
          <button>{{ t('files.create') }}</button>
        </div>
      </form>
    </Modal>

    <Modal v-if="moving" :title="t('files.move_title', { name: nameOf(moving.path) })" @close="moving = null">
      <form class="stack" @submit.prevent="saveMove">
        <div v-if="moveError" class="alert err">{{ moveError }}</div>
        <div class="field">
          <label for="files-move-name">{{ t('files.new_name') }}</label>
          <input id="files-move-name" v-model="moveForm.name" required maxlength="255" autofocus />
        </div>
        <div class="field">
          <label for="files-move-folder">{{ t('files.target_folder') }}</label>
          <select id="files-move-folder" v-model="moveForm.folder">
            <option v-for="p in moveTargets" :key="p" :value="p">{{ folderLabel(p) }}</option>
          </select>
        </div>
        <div class="modal-foot">
          <button type="button" class="ghost" @click="moving = null">{{ t('common.cancel') }}</button>
          <button>{{ t('common.save') }}</button>
        </div>
      </form>
    </Modal>
  </div>
</template>

<style scoped>
.files-page {
  min-height: 60vh;
}
.pc-hint {
  margin: -6px 0 12px;
}
.usage {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 12px;
  margin-bottom: 12px;
}
.usage-bar {
  flex: 1 1 200px;
  max-width: 360px;
  height: 8px;
  border-radius: 4px;
  background: var(--bg-soft);
  border: 1px solid var(--border);
  overflow: hidden;
}
.usage-fill {
  height: 100%;
  background: var(--accent);
}
.usage.full .usage-fill {
  background: var(--warn);
}
.crumbs {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 8px;
  margin-bottom: 12px;
  overflow-wrap: anywhere;
}
button.linkish {
  background: none;
  border: 0;
  padding: 0;
  color: var(--accent);
  font: inherit;
  cursor: pointer;
  text-align: left;
  overflow-wrap: anywhere;
}
button.linkish:hover {
  text-decoration: underline;
}
.drop {
  border-style: dashed;
  text-align: center;
  color: var(--muted);
  padding: 18px 12px;
}
.drop.over {
  border-color: var(--accent);
  background: var(--accent-soft);
  color: var(--text);
}
.uploads h2 {
  margin: 0;
  font-size: 15px;
}
.uploads ul {
  list-style: none;
  margin: 8px 0 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.upload-head {
  gap: 8px;
}
.upload-name {
  overflow-wrap: anywhere;
}
.ask {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.ask .actions {
  flex-wrap: wrap;
}
.ok-text {
  color: var(--ok);
}
.err-text {
  color: var(--danger);
}
td.name {
  overflow-wrap: anywhere;
}
a.button {
  /* a link that looks like button.ghost.small (main-style.css) */
  display: inline-block;
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text);
  padding: 5px 9px;
  font-size: 13px;
  white-space: nowrap;
  text-decoration: none;
}
a.button:hover {
  filter: brightness(1.1);
}
/* a finger: the 44 px minimum (app.css) needs the label centred, as in the buttons beside it */
@media (pointer: coarse) {
  a.button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
}
@media (width<=600px) {
  .head-actions {
    width: 100%;
    justify-content: flex-start;
  }
}
</style>
