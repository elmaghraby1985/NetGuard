Imports System.Windows

Partial Public Class App
    Inherits Global.System.Windows.Application

    Protected Overrides Sub OnStartup(e As StartupEventArgs)
        MyBase.OnStartup(e)
        ShutdownMode = ShutdownMode.OnExplicitShutdown
        If Not UserVault.Authenticate(Nothing, False) Then
            Shutdown()
            Return
        End If
        MainWindow = New NetGuard.MainWindow()
        ShutdownMode = ShutdownMode.OnMainWindowClose
        MainWindow.Show()
    End Sub
End Class
