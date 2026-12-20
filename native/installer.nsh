# MyGo 的安装程序按当前用户运行。仅在已有服务且用户确认时请求管理员权限。
!macro customInstall
  ClearErrors
  ExecWait '"$INSTDIR\ANSSL.exe" --check-service-upgrade' $0
  IfErrors syncFailed
  StrCmp $0 0 syncDone
  MessageBox MB_YESNO|MB_ICONQUESTION "是否同步更新本账号的 ANSSL 开机部署服务？需要管理员权限。稍后也可以用管理员身份打开 ANSSL 完成同步。" /SD IDNO IDNO syncDone
  ClearErrors
  ExecShellWait "runas" "$INSTDIR\ANSSL.exe" "--sync-deployment-service" SW_SHOWNORMAL
  IfErrors syncFailed
  ExecWait '"$INSTDIR\ANSSL.exe" --check-service-upgrade' $0
  IfErrors syncFailed
  StrCmp $0 0 syncDone
  syncFailed:
    MessageBox MB_OK|MB_ICONEXCLAMATION "无法确认后台服务已更新，请以管理员身份打开 ANSSL，在连接设置中检查服务版本。" /SD IDOK
  syncDone:
!macroend

# 先确认服务已移除，再让 MyGo 删除程序和卸载登记。取消、拒绝提权及静默卸载均不能留下无人管理的服务。
!macro customUnInstallBefore
  ClearErrors
  ExecWait '"$INSTDIR\ANSSL.exe" --check-service-removal' $0
  IfErrors removeFailed
  StrCmp $0 0 removeDone
  MessageBox MB_OKCANCEL|MB_ICONQUESTION "卸载将同时关闭本账号的开机部署服务，并把配置保存回当前用户。已安装证书和 IIS 绑定会保留。是否以管理员身份继续？" /SD IDCANCEL IDCANCEL removeCancelled
  ClearErrors
  ExecShellWait "runas" "$INSTDIR\ANSSL.exe" "--remove-deployment-service" SW_SHOWNORMAL
  IfErrors removeFailed
  ExecWait '"$INSTDIR\ANSSL.exe" --check-service-removal' $0
  IfErrors removeFailed
  StrCmp $0 0 removeDone
  removeFailed:
    MessageBox MB_OK|MB_ICONEXCLAMATION "无法确认后台服务已关闭。请以管理员身份打开 ANSSL，检查配置并关闭开机自动部署后再卸载。" /SD IDOK
  removeCancelled:
    Abort "已取消卸载，保留桌面程序。"
  removeDone:
!macroend
