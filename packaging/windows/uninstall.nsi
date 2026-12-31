Unicode true
RequestExecutionLevel user
Name "验真关（VerityGate）"
OutFile "BuildUninstaller.exe"
SilentInstall silent
SilentUnInstall silent
AutoCloseWindow true
Section
  WriteUninstaller "$EXEDIR\uninstall.exe"
SectionEnd
Section "Uninstall"
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "RemoveWorker.exe"
  ClearErrors
  ExecWait '"$PLUGINSDIR\RemoveWorker.exe"' $0
  IfErrors failed
  SetErrorLevel $0
  Quit
  failed:
    MessageBox MB_ICONSTOP "无法启动卸载程序。"
    SetErrorLevel 1
SectionEnd
