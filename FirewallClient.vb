Imports System.Diagnostics
Imports System.IO
Imports System.Text
Imports System.Text.Json
Imports System.Threading.Tasks

Public NotInheritable Class FirewallClient
    Private Sub New()
    End Sub

    Private Shared ReadOnly JsonOptions As New JsonSerializerOptions With {.PropertyNameCaseInsensitive = True}

    Public Shared Async Function ExecuteAsync(action As String, Optional payload As Object = Nothing) As Task(Of EngineResult)
        Dim scriptPath = Path.Combine(AppContext.BaseDirectory, "FirewallEngine.ps1")
        Dim psPath = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe")
        If Not File.Exists(scriptPath) Then Throw New FileNotFoundException("FirewallEngine.ps1 is missing.", scriptPath)
        If Not File.Exists(psPath) Then Throw New FileNotFoundException("Windows PowerShell is missing.", psPath)
        Dim utf8 As New UTF8Encoding(False)
        Dim psi As New ProcessStartInfo With {
            .FileName = psPath,
            .UseShellExecute = False,
            .CreateNoWindow = True,
            .RedirectStandardInput = True,
            .RedirectStandardOutput = True,
            .RedirectStandardError = True,
            .StandardInputEncoding = utf8,
            .StandardOutputEncoding = utf8,
            .StandardErrorEncoding = utf8,
            .WorkingDirectory = Environment.SystemDirectory
        }
        For Each a As String In {"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath, "-Action", action}
            psi.ArgumentList.Add(a)
        Next
        Using proc As New Process With {.StartInfo = psi}
            If Not proc.Start() Then Throw New InvalidOperationException("PowerShell failed to start.")
            Dim readOut = proc.StandardOutput.ReadToEndAsync()
            Dim readErr = proc.StandardError.ReadToEndAsync()
            Try
                Dim inputJson = If(payload Is Nothing, "{}", JsonSerializer.Serialize(payload, JsonOptions))
                Await proc.StandardInput.WriteAsync(inputJson)
            Finally
                proc.StandardInput.Close()
            End Try
            Await proc.WaitForExitAsync()
            Dim output = Await readOut
            Dim errors = Await readErr
            Dim result As EngineResult
            Try
                result = JsonSerializer.Deserialize(Of EngineResult)(output.Trim(), JsonOptions)
            Catch ex As JsonException
                Throw New InvalidOperationException("Invalid firewall engine response: " & output & Environment.NewLine & errors, ex)
            End Try
            If result Is Nothing Then Throw New InvalidOperationException("Empty firewall engine response. " & errors)
            If proc.ExitCode <> 0 Then
                result.Ok = False
                If String.IsNullOrWhiteSpace(result.Message) Then result.Message = errors
            End If
            Return result
        End Using
    End Function
End Class
