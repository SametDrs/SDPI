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
