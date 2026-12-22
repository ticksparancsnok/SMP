// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

// Friendly names for the types generated from the server's OpenAPI schema.
// Regenerate after backend changes:
//   (cd ../server && smp openapi -o ../WEBUI/openapi.json) && npm run gen:api
import type { components } from './schema'

type S = components['schemas']

export type Me = S['MeOut']
export type PreferencesPatch = S['PreferencesPatch']
export type User = S['UserOut']
export type UserCreate = S['UserCreate']
export type UserCreated = S['UserCreated']
export type PasswordReset = S['PasswordResetOut']
export type DirectoryWarning = S['DirectoryWarning']
export type DirectoryStatus = S['StatusOut']
export type DirectoryRun = S['RunOut']
export type FilesStorage = S['StorageOut']
export type RoleIn = S['RoleIn']
export type Role = S['Role']
export type RoleOut = S['RoleOut']
export type Building = S['BuildingOut']
export type Group = S['GroupOut']
export type Member = S['MemberOut']
export type Room = S['RoomOut']
export type Device = S['DeviceOut']
export type DeviceStatus = S['DeviceStatus']
export type DeviceTunnel = S['DeviceTunnel']
export type DeviceJoin = S['DeviceJoin']
export type TunnelGateway = S['GatewayOut']
export type JoinRequest = S['JoinRequestOut']
export type ApproveIn = S['ApproveIn']
export type InstallCommand = S['InstallCommandOut']
export type AgentDownload = S['DownloadInfo']
export type ClassroomRoom = S['RoomSummary']
export type ClassroomRoomView = S['RoomView']
export type ClassroomLayout = S['LayoutModel']
export type ScreenDevice = S['ScreenDevice']
export type WatchOut = S['WatchOut']
export type WatchDevice = S['WatchDevice']
export type FrameInfo = S['FrameInfo']
export type LockOut = S['LockOut']
export type ActionOut = S['ActionOut']
export type SetLayoutView = S['SetLayoutView']
export type LockLogoInfo = S['LogoInfo']
export type SoftwareUpload = S['SoftwareUploadOut']
export type SoftwarePackage = S['SoftwarePackageOut']
export type SoftwarePackageIn = S['SoftwarePackageIn']
export type SoftwareAssignment = S['SoftwareAssignmentOut']
export type SoftwareDeviceState = S['SoftwareDeviceStateOut']
export type SoftwarePackageState = S['SoftwarePackageStateOut']
export type Policy = S['PolicyOut']
export type Schedule = S['ScheduleOut']
export type Assignment = S['AssignmentOut']
export type TargetType = S['TargetType']
export type TimetableWeek = S['TimetableWeekOut']
export type HeldLesson = S['HeldLessonOut']
export type LessonSaved = S['LessonSavedOut']
export type DayOff = S['DayOffOut']
export type BellPeriod = S['BellPeriod']
export type BellsSaved = S['BellsSavedOut']
export type AuditEntry = S['AuditOut']
export type Token = S['TokenOut']
export type TokenCreated = S['TokenCreated']
export type Widget = S['Widget']
export type ShortLink = S['LinkOut']
export type ImportResult = S['ImportResult']
export type DnsEntry = S['EntryOut']
export type DnsEntryIn = S['EntryIn']
export type DnsImportJob = S['ImportJobOut']
export type DnsStatus = S['SyncStatusOut']
export type DnsAllowEntry = S['AllowEntryOut']
export type DnsAllowIn = S['AllowIn']
export type DnsAllowlist = S['AllowlistOut']
export type FileEntry = S['FileEntryOut']
export type FileTree = S['TreeOut']

export interface Page<T> {
  items: T[]
  total: number
}

// /modules returns plain dicts (see Module.manifest() in server/smp/core/module.py).
export interface UiRoute {
  path: string
  title: string
  icon: string
  permission: string | null
  section: string
}

export interface JsonSchema {
  type?: string
  title?: string
  description?: string
  default?: unknown
  enum?: unknown[]
  minimum?: number
  maximum?: number
  items?: JsonSchema
  anyOf?: JsonSchema[]
  properties?: Record<string, JsonSchema>
}

export interface Manifest {
  name: string
  title: string
  version: string
  description: string
  permissions: { code: string; description: string; default_roles: string[]; room_scoped: boolean }[]
  ui_routes: UiRoute[]
  events: { subject: string; description: string }[]
  settings_schema: JsonSchema | null
  settings_permission: string | null
  policy_permission: string | null
  policy_schema: JsonSchema | null
}
export type RoomAllowedItem = S['RoomAllowedItem']
export type RoomAllowed = S['RoomAllowedOut']
export type DcStatus = S['DcStatusOut']
export type Versions = S['VersionsOut']
