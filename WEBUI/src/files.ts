// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// "My files" (views/FilesView.vue): the folder tree of GET /files/tree. Paths are "/"-separated and relative
// ("Essays/essay.docx"); the server lists a folder only when it was created or is empty, the others are implied by
// the paths of the files in them. Names are compared as Windows compares them (letter case doesn't count), like
// the server (server/smp/modules/files/storage.py path_key, clean_path).
import type { FileEntry } from './api/types'

/** "a/b/c.txt" -> "a/b"; a top-level name -> "". */
export const parentOf = (path: string) => path.slice(0, Math.max(path.lastIndexOf('/'), 0))
/** "a/b/c.txt" -> "c.txt". */
export const nameOf = (path: string) => path.slice(path.lastIndexOf('/') + 1)
/** A name inside a folder ("" is the top). */
export const joinPath = (folder: string, name: string) => (folder ? `${folder}/${name}` : name)

/** What makes two paths the same file on Windows: upper case one character at a time, like NTFS (and the server). */
export function pathKey(path: string): string {
  let key = ''
  for (const c of path) {
    const u = c.toUpperCase()
    key += u.length === 1 ? u : c
  }
  return key
}

/** The folders above `path`: "a/b/c.txt" -> ["a", "a/b"]. */
export function ancestors(path: string): string[] {
  const parts = path.split('/').slice(0, -1)
  return parts.map((_, i) => parts.slice(0, i + 1).join('/'))
}

/** `path` is `folder` or inside it. */
export const isWithin = (path: string, folder: string) =>
  pathKey(path) === pathKey(folder) || pathKey(path).startsWith(pathKey(folder) + '/')

export interface FolderRow {
  path: string
  name: string
  /** the sizes of every file inside it, at any depth */
  size: number
  /** the newest change inside it (or of the folder itself); null: none known */
  modified_at: string | null
  /** files and folders inside it, at any depth */
  count: number
}

/** Every folder: created ones and the ones implied by a path, by key (the first spelling seen wins). */
export function allFolders(entries: readonly FileEntry[]): Map<string, string> {
  const folders = new Map<string, string>()
  const add = (path: string) => {
    const key = pathKey(path)
    if (!folders.has(key)) folders.set(key, path)
  }
  for (const e of entries) {
    for (const a of ancestors(e.path)) add(a)
    if (e.is_folder) add(e.path)
  }
  return folders
}

/** What is directly inside `folder` ("" is the top): its folders and its files, each sorted by name. */
export function listFolder(
  entries: readonly FileEntry[],
  folder: string,
  compare: (a: string, b: string) => number,
): { folders: FolderRow[]; files: FileEntry[] } {
  const here = pathKey(folder)
  const depth = folder ? folder.split('/').length : 0
  const rows = new Map<string, FolderRow & { inside: Set<string> }>()
  const files: FileEntry[] = []
  for (const e of entries) {
    const parts = e.path.split('/')
    if (parts.length <= depth) continue
    if (depth && pathKey(parts.slice(0, depth).join('/')) !== here) continue
    if (parts.length === depth + 1 && !e.is_folder) {
      files.push(e)
      continue
    }
    // a folder here: this entry is that folder (a created one) or something inside it
    const path = parts.slice(0, depth + 1).join('/')
    const key = pathKey(path)
    let row = rows.get(key)
    if (!row) {
      row = { path, name: nameOf(path), size: 0, modified_at: null, count: 0, inside: new Set() }
      rows.set(key, row)
    }
    // everything inside it: this entry and the folders between
    for (let i = depth + 2; i <= parts.length; i++) row.inside.add(pathKey(parts.slice(0, i).join('/')))
    if (!e.is_folder && parts.length > depth + 1) row.size += e.size
    if (!row.modified_at || e.modified_at > row.modified_at) row.modified_at = e.modified_at
  }
  const folders = [...rows.values()].map(({ inside, ...row }) => ({ ...row, count: inside.size }))
  return {
    folders: folders.sort((a, b) => compare(a.name, b.name)),
    files: files.sort((a, b) => compare(nameOf(a.path), nameOf(b.path))),
  }
}

/** A name like `name` that is not taken: "essay.docx" -> "essay (2).docx", then "essay (3).docx"... */
export function freeName(name: string, taken: (name: string) => boolean): string {
  if (!taken(name)) return name
  const dot = name.lastIndexOf('.')
  const [stem, ext] = dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, '']
  for (let i = 2; ; i++) {
    const candidate = `${stem} (${i})${ext}`
    if (!taken(candidate)) return candidate
  }
}

const BAD_CHARS = /[<>:"|?*\\/\u0000-\u001f\u007f]/
const RESERVED = new Set([
  'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$',
  ...[...'123456789¹²³'].flatMap((d) => [`COM${d}`, `LPT${d}`]),
])

/** Why a file or folder name typed in the UI can't be used, as the server's files.bad_path reason; null: it can.
 *  The server checks again (and the whole path); this only answers at once. */
export function nameProblem(raw: string): string | null {
  const name = raw.normalize('NFC')
  if (!name) return 'empty'
  if (name === '.' || name === '..') return 'empty_part'
  if (name.length > 255) return 'name_too_long'
  if (BAD_CHARS.test(name)) return 'bad_character'
  if (/[. ]$/.test(name)) return 'trailing_dot_or_space'
  if (RESERVED.has(name.split('.')[0]!.trimEnd().toUpperCase())) return 'reserved_name'
  return null
}
