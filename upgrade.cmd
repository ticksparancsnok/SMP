@echo off
rem Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
rem License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
rem Attribution required in modified versions: see NOTICE

rem SMP on Windows: runs upgrade.sh (see install.cmd). Options are passed on (upgrade.cmd --rollback).
setlocal
set "SMP_SCRIPT=upgrade.sh"
call "%~dp0install.cmd" %*
