!macro NSIS_HOOK_PREINSTALL
  ; Stop a running SDPI and its engine so files can be replaced
  nsExec::Exec 'taskkill /F /IM sdpi.exe /T'
  nsExec::Exec 'taskkill /F /IM sdpi-engine.exe'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'taskkill /F /IM sdpi.exe /T'
  nsExec::Exec 'taskkill /F /IM sdpi-engine.exe'
  nsExec::Exec 'schtasks /Delete /TN SDPI_AutoStart /F'
  ReadEnvStr $0 ProgramData
  ${If} $0 != ""
    RMDir /r "$0\SDPI"
  ${EndIf}
!macroend
