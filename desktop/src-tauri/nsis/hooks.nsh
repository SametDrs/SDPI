!macro NSIS_HOOK_PREINSTALL
  ; Stop a running SDPI and its engine so files can be replaced
  nsExec::Exec 'taskkill /F /IM sdpi.exe /T'
  nsExec::Exec 'taskkill /F /IM sdpi-engine.exe'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'taskkill /F /IM sdpi.exe /T'
  nsExec::Exec 'taskkill /F /IM sdpi-engine.exe'
  ; Real uninstall only (not when an update runs the old uninstaller):
  ; remove the autostart task. Settings in ProgramData are kept.
  ${If} $UpdateMode <> 1
    nsExec::Exec 'schtasks /Delete /TN SDPI_AutoStart /F'
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; "Uygulama verilerini sil" checked on a real uninstall: also remove
  ; settings and logs in %ProgramData%\SDPI (admin-only ACL, written by the app).
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    ReadEnvStr $0 ProgramData
    ${If} $0 != ""
      RMDir /r "$0\SDPI"
    ${EndIf}
  ${EndIf}
!macroend
