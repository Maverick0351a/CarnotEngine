@echo off
rem Builds play-foxhound.exe: play-foxhound.ps1 as a program Steam will take.
rem Steam's "Add a Non-Steam Game" browser lists .exe files only, so the script cannot be
rem picked there; the program it builds starts PowerShell with that script and hands every
rem argument on, so Steam's launch options are the script's own (see play-steam.rs).
rem
rem   scripts\build-steam-launcher.cmd
rem
rem Needs Rust (rustup.rs), which this repository needs anyway; nothing is downloaded and
rem no crate is used. Run it again after play-steam.rs changes.
setlocal EnableExtensions
pushd "%~dp0"

rem rustup's folder is not on every PATH (this repository is built from one that has it):
rem the shim there picks the toolchain of rust-toolchain.toml at the repository's root.
set "RUSTC="
for %%R in (rustc.exe) do if not defined RUSTC if exist "%%~$PATH:R" set "RUSTC=%%~$PATH:R"
if not defined RUSTC if exist "%USERPROFILE%\.cargo\bin\rustc.exe" set "RUSTC=%USERPROFILE%\.cargo\bin\rustc.exe"
if not defined RUSTC if exist "%CARGO_HOME%\bin\rustc.exe" set "RUSTC=%CARGO_HOME%\bin\rustc.exe"
if not defined RUSTC (
  echo No rustc: install Rust from https://rustup.rs, then run this again.
  popd
  exit /b 1
)

"%RUSTC%" --edition 2021 -O -C strip=symbols -o play-foxhound.exe play-steam.rs
if errorlevel 1 (
  echo The build failed; see the lines above.
  popd
  exit /b 1
)

echo Built "%~dp0play-foxhound.exe"
echo Point Steam at it: Add a Non-Steam Game, Browse, this file; then put the title's path
echo into the game's Launch Options, e.g.
echo     "D:\Games\MyDump\game_scarlett_master.exe"
popd
exit /b 0
