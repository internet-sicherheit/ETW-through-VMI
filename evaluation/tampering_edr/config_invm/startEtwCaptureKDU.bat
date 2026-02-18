C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe create trace measurement -o C:\measurement.etl -max 1000 -bs 1024 -m stop -ets"

C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Kernel-Process      0x0000000000000070 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Kernel-File         0x0000000000001FF0 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Kernel-Registry     0x000000000001FFF7 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Kernel-Network      0xFFFFFFFFFFFFFFFF 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Powershell          0xFFFFFFFFFFFFFFFF 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Services            0xFFFFFFFFFFFFFFFF 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-TaskScheduler       0xFFFFFFFFFFFFFFFF 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Threat-Intelligence 0xFFFFFFFFFFFFFFFF 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-SmartScreen         0xFFFFFFFFFFFFFFFF 0xFF -ets"
C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p Microsoft-Windows-Audit-CVE           0xFFFFFFFFFFFFFFFF 0xFF -ets"

C:\kdu\kdu.exe -prv 2 -pse "C:\Windows\System32\logman.exe update trace measurement -p ETWStim 0xFFFFFFFFFFFFFFFF 0xFF -ets"
