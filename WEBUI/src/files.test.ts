// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// My files: the folders come from the paths (a file's folders are implied), names compare as on Windows, and
// "keep both" finds a free name.
import { describe, expect, it } from 'vitest'
import { allFolders, freeName, listFolder, nameProblem, parentOf, pathKey } from './files'

const entry = (path: string, size = 0, is_folder = false, modified_at = '2026-12-01T10:00:00Z') => ({
  path, size, is_folder, sha256: is_folder ? null : 'ab'.repeat(32), modified_at,
})
const byName = (a: string, b: string) => a.localeCompare(b)

describe('the folder tree', () => {
  const entries = [
    entry('Essays/2026/essay.docx', 100, false, '2026-12-05T10:00:00Z'),
    entry('Essays/notes.txt', 10),
    entry('Empty', 0, true),
    entry('top.txt', 5),
    entry('Photos/a/b/c.jpg', 1000),
  ]

  it('knows the folders implied by paths and the created ones', () => {
    expect([...allFolders(entries).values()].sort()).toEqual(['Empty', 'Essays', 'Essays/2026', 'Photos', 'Photos/a', 'Photos/a/b'])
  })

  it('lists a folder: its folders (with what is inside) and its files', () => {
    const top = listFolder(entries, '', byName)
    expect(top.folders.map((f) => [f.name, f.size, f.count])).toEqual([
      ['Empty', 0, 0],
      ['Essays', 110, 3], // 2026, 2026/essay.docx, notes.txt
      ['Photos', 1000, 3], // a, a/b, a/b/c.jpg
    ])
    expect(top.folders[1]!.modified_at).toBe('2026-12-05T10:00:00Z')
    expect(top.files.map((f) => f.path)).toEqual(['top.txt'])

    const essays = listFolder(entries, 'essays', byName) // letter case doesn't count
    expect(essays.folders.map((f) => f.path)).toEqual(['Essays/2026'])
    expect(essays.files.map((f) => f.path)).toEqual(['Essays/notes.txt'])
    expect(listFolder(entries, 'Nowhere', byName)).toEqual({ folders: [], files: [] })
  })

  it('splits paths', () => {
    expect(parentOf('a/b/c.txt')).toBe('a/b')
    expect(parentOf('c.txt')).toBe('')
    expect(pathKey('Straße/Ä.txt')).toBe('STRAßE/Ä.TXT') // one character at a time, like NTFS
  })
})

describe('keep both', () => {
  it('numbers the name before its extension', () => {
    const taken = new Set(['essay.docx', 'essay (2).docx', 'README'])
    const isTaken = (n: string) => taken.has(n)
    expect(freeName('essay.docx', isTaken)).toBe('essay (3).docx')
    expect(freeName('README', isTaken)).toBe('README (2)')
    expect(freeName('new.txt', isTaken)).toBe('new.txt')
  })
})

describe('names', () => {
  it('says what the server would say about a name', () => {
    expect(nameProblem('Essays')).toBeNull()
    expect(nameProblem('')).toBe('empty')
    expect(nameProblem('..')).toBe('empty_part')
    expect(nameProblem('a/b')).toBe('bad_character')
    expect(nameProblem('what?')).toBe('bad_character')
    expect(nameProblem('dot.')).toBe('trailing_dot_or_space')
    expect(nameProblem('con.txt')).toBe('reserved_name')
    expect(nameProblem('x'.repeat(256))).toBe('name_too_long')
  })
})
