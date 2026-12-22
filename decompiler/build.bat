@echo off
setlocal
if "%~1"=="" (echo usage: build.bat ^<ghidra folder^> [output folder] & exit /b 2)
set "HERE=%~dp0"
set "SRC=%~f1\Ghidra\Features\Decompiler\src\decompile\cpp"
set "LANGS=%~f1\Ghidra\Processors\x86\data\languages"
set "OUT=%~f2"
if "%~2"=="" for %%i in ("%HERE%..\target\release\decompiler") do set "OUT=%%~fi"
if not exist "%SRC%\libdecomp.cc" (echo no Ghidra decompiler source in "%SRC%" & exit /b 1)
set "OBJ=%HERE%..\target\decompiler"
if not exist "%OBJ%" mkdir "%OBJ%"
if not exist "%OUT%\spec" mkdir "%OUT%\spec"
where cl >nul 2>nul || for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath`) do call "%%i\VC\Auxiliary\Build\vcvars64.bat" >nul 2>nul
where cl >nul 2>nul || (echo the Visual Studio C++ build tools were not found & exit /b 1)
pushd "%SRC%"
set "F=/nologo /O2 /EHsc /MT /MP10 /std:c++17 /DNOMINMAX /D_WINDOWS /D_CRT_SECURE_NO_WARNINGS /DLOCAL_ZLIB /DNO_GZIP /w /wd4267 /wd4018 /wd4244 /I."
set "CC="
for %%f in (xml marshal space float address pcoderaw translate opcodes globalcontext capability architecture options graph cover block cast typeop database cpool comment stringmanage modelrules fspec action loadimage grammar varnode op type variable varmap jumptable emulate emulateutil flow userop expression multiprecision funcdata funcdata_block funcdata_op funcdata_varnode unionresolve pcodeinject heritage prefersplit rangeutil ruleaction subflow blockaction merge double transform constseq bitfield coreaction condexe override dynamic crc32 prettyprint printlanguage printc printjava memstate opbehavior paramid signature sleigh pcodeparse pcodecompile sleighbase slghsymbol slghpatexpress slghpattern semantics context slaformat compression filemanage sleigh_arch inject_sleigh libdecomp) do call set "CC=%%CC%% %%f.cc"
cl %F% /c /Fo"%OBJ%\\" %CC% "%HERE%helper.cc" ..\zlib\adler32.c ..\zlib\deflate.c ..\zlib\inffast.c ..\zlib\inflate.c ..\zlib\inftrees.c ..\zlib\trees.c ..\zlib\zutil.c
if errorlevel 1 (popd & exit /b 1)
popd
link /nologo /OUT:"%OUT%\fastre-decomp.exe" "%OBJ%\*.obj"
if errorlevel 1 exit /b 1
for %%f in (x86-64.sla x86-64.pspec x86-64-win.cspec x86-64-golang.cspec) do copy /y "%LANGS%\%%f" "%OUT%\spec\" >nul || exit /b 1
copy /y "%HERE%x86.ldefs" "%OUT%\spec\" >nul
copy /y "%~f1\LICENSE" "%OUT%\spec\GHIDRA-LICENSE.txt" >nul
echo Built "%OUT%\fastre-decomp.exe"
