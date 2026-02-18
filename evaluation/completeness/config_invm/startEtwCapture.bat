logman create trace measurement -o C:\measurement.etl -max 1000 -bs 1024 -m stop -ets

logman update trace measurement -p Microsoft-Windows-Kernel-File     0xFFFFFFFFFFFFFFFF 0xFF -ets
logman update trace measurement -p Microsoft-Windows-Kernel-Registry 0xFFFFFFFFFFFFFFFF 0xFF -ets

logman update trace measurement -p ETWStim                           0xFFFFFFFFFFFFFFFF 0xFF -ets
