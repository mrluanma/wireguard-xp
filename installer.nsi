!include "MUI2.nsh"

Name "WireGuard XP"
OutFile "wireguard-xp-setup.exe"
InstallDir "$PROGRAMFILES\WireGuard XP"
InstallDirRegKey HKLM "Software\WireGuardXP" "InstallDir"
RequestExecutionLevel admin
XPStyle on

Function .onInit
    SetShellVarContext all
FunctionEnd

Function un.onInit
    SetShellVarContext all
FunctionEnd

!define MUI_ICON   "src\wg.ico"
!define MUI_UNICON "src\wg.ico"
!define MUI_ABORTWARNING

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "UNLICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Install"
    SetOutPath "$INSTDIR"
    File "wg.exe"
    File "wg-gui.exe"
    File "UNLICENSE"
    SetOutPath "$INSTDIR\driver"
    File "driver\oem5.inf"
    File "driver\tap0901.sys"

    WriteRegStr HKLM "Software\WireGuardXP" "InstallDir" "$INSTDIR"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP" \
        "DisplayName" "WireGuard XP"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP" \
        "UninstallString" '"$INSTDIR\uninstall.exe"'
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP" \
        "DisplayIcon" '"$INSTDIR\wg-gui.exe",0'

    ; the unsigned-driver prompt may appear; the user clicks Continue Anyway
    DetailPrint "Installing TAP network adapter..."
    SetOutPath "$INSTDIR"
    ExecWait '"$INSTDIR\wg.exe" install-tap "$INSTDIR\driver\oem5.inf"' $0
    DetailPrint "install-tap exit code: $0"

    ; $DESKTOP/$SMPROGRAMS misbehave under some session contexts on XP;
    ; read the real shell folder paths from the registry instead
    ReadRegStr $0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" "Common Desktop"
    ReadRegStr $1 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" "Common Programs"
    CreateDirectory "$1\WireGuard XP"
    CreateShortCut  "$1\WireGuard XP\WireGuard XP.lnk" \
        "$INSTDIR\wg-gui.exe" "" "$INSTDIR\wg-gui.exe" 0
    CreateShortCut  "$0\WireGuard XP.lnk" \
        "$INSTDIR\wg-gui.exe" "" "$INSTDIR\wg-gui.exe" 0

    WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

Section "Uninstall"
    ReadRegStr $0 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" "Common Desktop"
    ReadRegStr $1 HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" "Common Programs"
    Delete "$0\WireGuard XP.lnk"
    RMDir /r "$1\WireGuard XP"
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP"
    DeleteRegKey HKLM "Software\WireGuardXP"
    ; the TAP adapter is left installed; remove it from Device Manager if unwanted
    RMDir /r "$INSTDIR"
SectionEnd
