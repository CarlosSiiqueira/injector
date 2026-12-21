@echo off
rem Compila o alvo de teste nativo x86 (testtarget.exe).
setlocal
set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
call %VCVARS% x86
if errorlevel 1 exit /b 1
set HERE=%~dp0
set OUT=%HERE%bin
if not exist "%OUT%" mkdir "%OUT%"
pushd "%HERE%"
cl /nologo /O2 /EHsc /MT /DWIN32_LEAN_AND_MEAN testtarget.cpp /Fo"%OUT%\\" /Fe"%OUT%\testtarget.exe"
set RC=%errorlevel%
popd
exit /b %RC%
