@echo off
rem Compila a DLL de hook nativa x86 (HwidSpoofNative.dll) com MSVC.
setlocal
set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
call %VCVARS% x86
if errorlevel 1 exit /b 1

set HERE=%~dp0
set OUTDIR=%1
if "%OUTDIR%"=="" set OUTDIR=bin
set OUT=%HERE%%OUTDIR%
if not exist "%OUT%" mkdir "%OUT%"
pushd "%HERE%"

cl /nologo /LD /O2 /EHa /MT /DWIN32_LEAN_AND_MEAN /DNDEBUG ^
   /Isrc /Ithird_party\minhook\include ^
   src\dllmain.cpp src\hooks.cpp src\config.cpp src\spoofvals.cpp ^
   third_party\minhook\src\buffer.c third_party\minhook\src\hook.c third_party\minhook\src\trampoline.c ^
   third_party\minhook\src\hde\hde32.c third_party\minhook\src\hde\hde64.c ^
   /Fo"%OUT%\\" /Fe"%OUT%\HwidSpoofNative.dll" ^
   /link /DEF:src\exports.def
set RC=%errorlevel%
popd
exit /b %RC%
