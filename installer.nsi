!include "MUI2.nsh"
!include "StrFunc.nsh"
!include "WinVer.nsh"
!include "LogicLib.nsh"
${Using:StrFunc} StrRep
${Using:StrFunc} UnStrRep

Name "WireGuard XP"
OutFile "wireguard-xp-setup.exe"
InstallDir "$PROGRAMFILES\WireGuard XP"
InstallDirRegKey HKLM "Software\WireGuardXP" "InstallDir"
RequestExecutionLevel admin
XPStyle on

Function .onInit
    SetShellVarContext all
    ; stop tunnels gracefully first (down undoes routes/DNS); taskkill
    ; then catches stragglers whose files would lock for overwrite
    IfFileExists "$INSTDIR\wg.exe" 0 +2
        ExecWait '"$INSTDIR\wg.exe" downall'
    ExecWait 'taskkill /F /IM wg.exe /IM wg-gui.exe'
FunctionEnd

Function un.onInit
    SetShellVarContext all
    IfFileExists "$INSTDIR\wg.exe" 0 +2
        ExecWait '"$INSTDIR\wg.exe" downall'
    ExecWait 'taskkill /F /IM wg.exe /IM wg-gui.exe'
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
    ; license texts/notices for every third-party component shipped below
    SetOutPath "$INSTDIR\licenses"
    File "licenses\THIRD-PARTY-NOTICES.txt"
    File "licenses\LICENSE-Apache-2.0.txt"
    File "licenses\LICENSE-boringtun.txt"
    File "licenses\LICENSE-wintun.txt"
    File "licenses\LICENSE-GPL-2.0.txt"
    SetOutPath "$INSTDIR"
    ; Vista+ uses wintun; XP keeps the bundled TAP driver
    ${If} ${AtLeastWinVista}
        File "driver\wintun.dll"
    ${Else}
        SetOutPath "$INSTDIR\driver"
        File "driver\oem5.inf"
        File "driver\tap0901.sys"
    ${EndIf}

    WriteRegStr HKLM "Software\WireGuardXP" "InstallDir" "$INSTDIR"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP" \
        "DisplayName" "WireGuard XP"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP" \
        "UninstallString" '"$INSTDIR\uninstall.exe"'
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP" \
        "DisplayIcon" '"$INSTDIR\wg-gui.exe",0'

    ; the unsigned-driver prompt may appear; the user clicks Continue Anyway
    ${If} ${AtLeastWinVista}
        DetailPrint "Adding firewall exception..."
        ExecWait 'netsh advfirewall firewall add rule name="WireGuard XP" dir=in action=allow program="$INSTDIR\wg.exe" enable=yes' $0
        DetailPrint "netsh advfirewall exit code: $0"
    ${Else}
        DetailPrint "Installing TAP network adapter..."
        SetOutPath "$INSTDIR"
        ExecWait '"$INSTDIR\wg.exe" install-tap "$INSTDIR\driver\oem5.inf"' $0
        DetailPrint "install-tap exit code: $0"
        ; without this the first Activate pops a Windows Security Alert
        DetailPrint "Adding firewall exception..."
        ExecWait 'netsh firewall add allowedprogram "$INSTDIR\wg.exe" "WireGuard XP" ENABLE' $0
        DetailPrint "netsh firewall exit code: $0"
    ${EndIf}

    ; resolve the real common shell folders; $DESKTOP/$SMPROGRAMS can be
    ; unusable on XP and even SHGetFolderPath returns forward slashes for
    ; the Common* CSIDs — normalize before CreateShortCut, which rejects them
    System::Call 'shell32::SHGetFolderPathW(i 0, i 0x19, i 0, i 0, w .r1)'
    System::Call 'shell32::SHGetFolderPathW(i 0, i 0x17, i 0, i 0, w .r0)'
    ${StrRep} $1 $1 "/" "\"
    ${StrRep} $0 $0 "/" "\"
    CreateDirectory "$0\WireGuard XP"
    CreateShortCut  "$0\WireGuard XP\WireGuard XP.lnk" \
        "$INSTDIR\wg-gui.exe" "" "$INSTDIR\wg-gui.exe" 0
    CreateShortCut  "$1\WireGuard XP.lnk" \
        "$INSTDIR\wg-gui.exe" "" "$INSTDIR\wg-gui.exe" 0

    WriteUninstaller "$INSTDIR\uninstall.exe"
SectionEnd

Section "Uninstall"
    System::Call 'shell32::SHGetFolderPathW(i 0, i 0x19, i 0, i 0, w .r1)'
    System::Call 'shell32::SHGetFolderPathW(i 0, i 0x17, i 0, i 0, w .r0)'
    ${UnStrRep} $1 $1 "/" "\"
    ${UnStrRep} $0 $0 "/" "\"
    Delete "$1\WireGuard XP.lnk"
    RMDir /r "$0\WireGuard XP"
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\WireGuardXP"
    DeleteRegKey HKLM "Software\WireGuardXP"
    ${If} ${AtLeastWinVista}
        ExecWait 'netsh advfirewall firewall delete rule name="WireGuard XP"'
    ${Else}
        ExecWait 'netsh firewall delete allowedprogram "$INSTDIR\wg.exe"'
    ${EndIf}
    ; the TAP adapter is left installed; remove it from Device Manager if unwanted
    ; conf\ holds private keys: never delete it silently — ask first,
    ; defaulting to keep
    ${If} ${FileExists} "$INSTDIR\conf\*.conf"
        MessageBox MB_YESNO|MB_DEFBUTTON2|MB_ICONEXCLAMATION \
            "Delete the saved tunnel configurations and private keys in $INSTDIR\conf?$\r$\n$\r$\nChoose No to keep them." \
            IDYES un_delconf
        Goto un_keepconf
        un_delconf:
        RMDir /r "$INSTDIR\conf"
        un_keepconf:
    ${EndIf}
    Delete "$INSTDIR\wg.exe"
    Delete "$INSTDIR\wg-gui.exe"
    Delete "$INSTDIR\UNLICENSE"
    Delete "$INSTDIR\uninstall.exe"
    Delete "$INSTDIR\wintun.dll"
    RMDir /r "$INSTDIR\licenses"
    RMDir /r "$INSTDIR\driver"
    ; non-recursive: only succeeds when nothing (e.g. a kept conf\) remains
    RMDir "$INSTDIR"
SectionEnd
