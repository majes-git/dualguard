Unicode true
!include MUI2.nsh
!include x64.nsh
!include LogicLib.nsh

Name "DualGuard"
OutFile "..\..\dist\dualguard_${VERSION}_windows_amd64.exe"
InstallDir "$PROGRAMFILES64\dualguard"
RequestExecutionLevel admin
ManifestDPIAware true

!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall\dualguard"
!define MUI_ICON "..\..\cmd\dualguard-ui\app.ico"
!define MUI_UNICON "..\..\cmd\dualguard-ui\app.ico"
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION StartUI
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE English
!insertmacro MUI_LANGUAGE German

LangString Needs64Bit ${LANG_ENGLISH} "DualGuard needs 64-bit Windows."
LangString Needs64Bit ${LANG_GERMAN} "DualGuard braucht ein 64-Bit-Windows."
LangString ServiceFailed ${LANG_ENGLISH} "The service could not be installed."
LangString ServiceFailed ${LANG_GERMAN} "Der Dienst ließ sich nicht installieren."

; Explorer starts the program without the rights of the installer.
Function StartUI
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\dualguard-ui.exe"'
FunctionEnd

!macro StopAll
  nsExec::Exec 'taskkill /f /im dualguard-ui.exe'
  Pop $0
  ${If} ${FileExists} "$INSTDIR\dualguard.exe"
    nsExec::ExecToLog '"$INSTDIR\dualguard.exe" uninstall-service'
    Pop $0
  ${EndIf}
!macroend

Section
  ${IfNot} ${RunningX64}
    Abort "$(Needs64Bit)"
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  !insertmacro StopAll
  SetOutPath $INSTDIR
  File ..\..\dist\windows\dualguard.exe
  File ..\..\dist\windows\dualguard-ui.exe
  File ..\..\dist\windows\wireguard.dll
  WriteUninstaller "$INSTDIR\uninstall.exe"
  nsExec::ExecToLog '"$INSTDIR\dualguard.exe" install-service'
  Pop $0
  ${If} $0 != 0
    SetErrorLevel 2
    Abort "$(ServiceFailed)"
  ${EndIf}
  CreateShortcut "$SMPROGRAMS\DualGuard.lnk" "$INSTDIR\dualguard-ui.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "dualguard" '"$INSTDIR\dualguard-ui.exe" /background'
  WriteRegStr HKLM "${UNINSTALL}" DisplayName "DualGuard"
  WriteRegStr HKLM "${UNINSTALL}" DisplayVersion "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL}" DisplayIcon "$INSTDIR\dualguard-ui.exe"
  WriteRegStr HKLM "${UNINSTALL}" UninstallString '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "${UNINSTALL}" NoModify 1
  WriteRegDWORD HKLM "${UNINSTALL}" NoRepair 1
SectionEnd

; The profiles in ProgramData stay, so that a new installation finds them.
Section Uninstall
  SetRegView 64
  SetShellVarContext all
  !insertmacro StopAll
  Delete "$INSTDIR\dualguard.exe"
  Delete "$INSTDIR\dualguard-ui.exe"
  Delete "$INSTDIR\wireguard.dll"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\DualGuard.lnk"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "dualguard"
  DeleteRegKey HKLM "${UNINSTALL}"
SectionEnd
