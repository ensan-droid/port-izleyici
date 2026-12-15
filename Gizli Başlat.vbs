' Port İzleyici'yi pencere açmadan başlatır (oturum açılışında otomatik çalışır)
Set sh = CreateObject("WScript.Shell")
dir = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = dir
sh.Run """C:\Program Files\nodejs\node.exe"" server.js", 0, False
