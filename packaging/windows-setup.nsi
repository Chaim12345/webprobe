; The Windows installer (#1774). packaging/windows-setup.sh fills in VERSION,
; FILES (the folder of the unpacked .zip) and OUT.
; It installs for the current user, so it needs no administrator. `/S` installs
; without questions and `/D=C:\some\folder`, as the last argument, elsewhere.

Unicode true
SetCompressor /SOLID lzma
!include MUI2.nsh
!include LogicLib.nsh
!include x64.nsh

!define KEY "Software\WebProbe"
!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall\WebProbe"

Name "WebProbe"
OutFile "${OUT}"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\WebProbe"
InstallDirRegKey HKCU "${KEY}" "InstallDir"
; A program that is running cannot be replaced: stop rather than leave a mix.
AllowSkipFiles off
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "WebProbe"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "WebProbe Setup"
VIAddVersionKey "LegalCopyright" "The WebProbe project"

!define MUI_FINISHPAGE_RUN "$INSTDIR\webprobe.exe"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "WebProbe needs a 64-bit Windows." /SD IDOK
    SetErrorLevel 1
    Quit
  ${EndIf}
FunctionEnd

Section
  SetOutPath "$INSTDIR"
  File "${FILES}\webprobe.exe"
  File "${FILES}\webprobe-headless.exe"
  File "${FILES}\webprobe-mcp.exe"
  File "${FILES}\README.md"
  File "${FILES}\THIRD-PARTY-LICENSES.txt"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\WebProbe.lnk" "$INSTDIR\webprobe.exe"

  WriteRegStr HKCU "${KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayName" "WebProbe"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayIcon" "$INSTDIR\webprobe.exe"
  WriteRegStr HKCU "${UNINSTALL}" "Publisher" "The WebProbe project"
  WriteRegStr HKCU "${UNINSTALL}" "URLInfoAbout" "https://github.com/Chaim12345/webprobe"
  WriteRegStr HKCU "${UNINSTALL}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL}" "NoRepair" 1
  SectionGetSize 0 $0
  WriteRegDWORD HKCU "${UNINSTALL}" "EstimatedSize" $0
SectionEnd

; Only what was installed: projects and settings are in %APPDATA%\webprobe, and
; the folder stays if the user kept something of theirs in it.
Section "Uninstall"
  ClearErrors
  Delete "$INSTDIR\webprobe.exe"
  Delete "$INSTDIR\webprobe-headless.exe"
  Delete "$INSTDIR\webprobe-mcp.exe"
  ${If} ${Errors}
    MessageBox MB_ICONSTOP "WebProbe is still running. Close it and uninstall again." /SD IDOK
    SetErrorLevel 1
    Quit
  ${EndIf}
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\THIRD-PARTY-LICENSES.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\WebProbe.lnk"
  DeleteRegKey HKCU "${UNINSTALL}"
  DeleteRegKey HKCU "${KEY}"
SectionEnd
