@echo off
rem Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
rem License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
rem Attribution required in modified versions: see NOTICE

rem SMP on Windows: runs uninstall.sh (see install.cmd). This DELETES ALL SMP DATA (it asks first).
setlocal
set "SMP_SCRIPT=uninstall.sh"
call "%~dp0install.cmd" %*
