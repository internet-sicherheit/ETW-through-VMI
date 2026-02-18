cd %~dp0


wevtutil.exe uninstall-manifest ETWStim.man


"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\mc.exe" -um ETWStim.man

"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\rc.exe" ETWStim.rc

"C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe" /dll /noentry /machine:x64 ETWStim.res /OUT:ETWStim.dll


wevtutil.exe install-manifest ETWStim.man


pause
