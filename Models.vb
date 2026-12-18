Imports System.IO
Imports System.Collections.Generic

Public Class AppRule
    Public Property ExePath As String = ""
    Public Property DisplayName As String = ""
    Public Property AppKind As String = "Desktop"
    Public Property InstallLocation As String = ""
    Public Property PackageFamilyName As String = ""
    Public Property PackageFullName As String = ""
    Public Property AppId As String = ""
    Public Property PackageSid As String = ""
    Public Property FirewallRuleName As String = ""
    Public Property Protocol As String = "TCP"
    Public Property RemoteAddress As String = "Any"
    Public Property RemotePort As String = "Any"
    Public ReadOnly Property FileName As String
        Get
            Return If(String.IsNullOrWhiteSpace(DisplayName), Path.GetFileName(ExePath), DisplayName)
        End Get
    End Property
End Class

Public Class WebsiteRule
    Public Property Name As String = ""
    Public Property Host As String = ""
    Public Property IncludeSubdomains As Boolean = True
    Public Property Enabled As Boolean = True
End Class

Public Class PolicyConfig
    Public Property OwnerSid As String = ""
    Public Property Websites As New List(Of WebsiteRule)
    Public Property WebsiteMode As Boolean
    Public Property Chrome As Boolean
    Public Property Edge As Boolean
    Public Property Rules As New List(Of AppRule)
    Public Property AllowDhcp As Boolean
    Public Property AllowPrinting As Boolean
    Public Property AllowRdp As Boolean
    Public Property AllowDns As Boolean
    Public Property RuleNames As New List(Of String)
End Class

Public Class EngineResult
    Public Property Apps As New List(Of AppRule)
    Public Property Ok As Boolean
    Public Property HasBackup As Boolean
    Public Property Verified As Boolean
    Public Property RestoreVerified As Boolean
    Public Property Pending As Boolean
    Public Property Config As PolicyConfig
    Public Property Details As String = ""
    Public Property BackupPath As String = ""
    Public Property LogPath As String = ""
    Public Property Message As String = ""
End Class
