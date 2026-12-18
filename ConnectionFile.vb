Imports System.Collections.Generic
Imports System.IO
Imports System.Linq
Imports System.Net
Imports System.Text.Json
Imports System.Text.Json.Serialization
Imports System.Text.RegularExpressions
Imports System.Windows
Imports Microsoft.Win32

Partial Public Class MainWindow
    Private Class Transfer
        Public Property Format As String
        Public Property Settings As PolicyConfig
    End Class

    Private Shared ReadOnly TransferOptions As New JsonSerializerOptions With {
        .WriteIndented = True, .IgnoreReadOnlyProperties = True, .MaxDepth = 10,
        .UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    }

    Private Shared Function TransferData(cfg As PolicyConfig) As Byte()
        ' Copy before removing local identity and generated rule IDs.
        Dim copy = JsonSerializer.Deserialize(Of PolicyConfig)(JsonSerializer.SerializeToUtf8Bytes(cfg))
        copy.OwnerSid = ""
        copy.RuleNames.Clear()
        For Each r In copy.Rules
            r.FirewallRuleName = ""
            r.PackageSid = ""
            r.PackageFullName = ""
            r.InstallLocation = ""
            If r.AppKind <> "Desktop" Then r.ExePath = ""
        Next
        Return JsonSerializer.SerializeToUtf8Bytes(New Transfer With {.Format = "NetGuard.Connections/1", .Settings = copy}, TransferOptions)
    End Function

    Private Function ReadTransfer(data As Byte()) As PolicyConfig
        Dim doc = JsonSerializer.Deserialize(Of Transfer)(data, TransferOptions)
        If doc Is Nothing OrElse doc.Format <> "NetGuard.Connections/1" Then Throw New InvalidDataException("اختر ملف إعدادات اتصال صادرًا من NetGuard.")
        Dim cfg = doc.Settings
        If cfg Is Nothing OrElse cfg.Rules Is Nothing OrElse cfg.Websites Is Nothing OrElse cfg.Rules.Count > 100 OrElse cfg.Websites.Count > 500 Then Throw New InvalidDataException("القوائم مفقودة أو تتجاوز الحدود المسموحة.")
        cfg.OwnerSid = AccountSid
        cfg.RuleNames = New List(Of String)
        cfg.Websites = cfg.Websites.Select(Function(w) NormalizeSite(w)).ToList()
        If cfg.Websites.Select(Function(w) w.Host).Distinct().Count() <> cfg.Websites.Count Then Throw New InvalidDataException("نطاقات مكررة.")
        Dim seen As New HashSet(Of String)(StringComparer.OrdinalIgnoreCase)
        For Each r In cfg.Rules
            If r Is Nothing OrElse Not (New String() {"TCP","UDP","Any"}).Contains(r.Protocol) Then Throw New InvalidDataException("بروتوكول غير صالح.")
            If r.RemotePort <> "Any" Then
                Dim port As Integer
                If r.Protocol = "Any" OrElse Not Integer.TryParse(r.RemotePort, port) OrElse port < 1 OrElse port > 65535 Then Throw New InvalidDataException("منفذ غير صالح.")
                r.RemotePort = port.ToString()
            End If
            If r.RemoteAddress <> "Any" Then
                Dim parts = If(r.RemoteAddress, "").Split("/"c)
                Dim addr As IPAddress = Nothing
                Dim bits As Integer
                If parts.Length > 2 OrElse parts(0).Contains("%"c) OrElse Not IPAddress.TryParse(parts(0), addr) Then Throw New InvalidDataException("عنوان IP غير صحيح.")
                If parts.Length = 2 AndAlso (Not Integer.TryParse(parts(1), bits) OrElse bits < 0 OrElse bits > addr.GetAddressBytes().Length * 8) Then Throw New InvalidDataException("شبكة غير صالحة.")
                r.RemoteAddress = addr.ToString() & If(parts.Length = 2, "/" & bits.ToString(), "")
            End If
            r.FirewallRuleName = ""
            r.PackageSid = ""
            r.InstallLocation = ""
            r.PackageFullName = ""
            If r.AppKind = "Desktop" Then
                If Not Regex.IsMatch(If(r.ExePath,""), "^[A-Za-z]:\\[^:*?""<>|\x00-\x1F]+\.exe\z", RegexOptions.IgnoreCase) Then Throw New InvalidDataException("مسار برنامج غير صالح.")
                r.ExePath = Path.GetFullPath(r.ExePath)
                r.AppId = ""
                r.PackageFamilyName = ""
                r.DisplayName = Path.GetFileName(r.ExePath)
            ElseIf (New String() {"AppContainer","PackagedDesktop"}).Contains(r.AppKind) AndAlso Regex.IsMatch(If(r.PackageFamilyName,""), "^[A-Za-z0-9.\-]+_[A-Za-z0-9]+\z") AndAlso Not String.IsNullOrWhiteSpace(r.AppId) Then
                r.ExePath = ""
                r.DisplayName = r.PackageFamilyName & "!" & r.AppId
            Else
                Throw New InvalidDataException("هوية التطبيق غير صحيحة.")
            End If
            If Not seen.Add(String.Join("|", RuleIdentity(r), r.Protocol, r.RemoteAddress, r.RemotePort)) Then Throw New InvalidDataException("قاعدة مكررة.")
        Next
        Return cfg
    End Function

    Private Sub ExportConnections_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim dlg As New SaveFileDialog With {.FileName="NetGuard-connections.json", .Filter="NetGuard (*.json)|*.json"}
            If Not dlg.ShowDialog(Me).GetValueOrDefault() Then Return
            Dim data = TransferData(EditorSettings())
            If data.Length > 8000000 Then Throw New InvalidDataException("حجم الملف يتجاوز الحد المسموح.")
            File.WriteAllBytes(dlg.FileName, data)
            MessageBox.Show(Me, "تم تصدير القوائم وخيارات الشبكة دون كلمة المرور. الملف مقروء ويتضمن مسارات وعناوين، فاحتفظ به في مكان آمن.")
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "تعذر التصدير")
        End Try
    End Sub

    Private Sub ImportConnections_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim dlg As New OpenFileDialog With {.Filter="NetGuard (*.json)|*.json"}
            If Not dlg.ShowDialog(Me).GetValueOrDefault() Then Return
            Dim cfg As PolicyConfig
            Using stream = File.OpenRead(dlg.FileName)
                If stream.Length > 8000000 Then Throw New InvalidDataException("ملف كبير جدًا.")
                Dim data(CInt(stream.Length)-1) As Byte
                stream.ReadExactly(data)
                cfg = ReadTransfer(data)
            End Using
            Dim missing = cfg.Rules.Where(Function(r) r.AppKind = "Desktop" AndAlso Not File.Exists(r.ExePath)).Select(Function(r) r.ExePath).ToList()
            Dim prompt = $"استبدال اختيارات الحساب بـ {cfg.Rules.Count} قاعدة و{cfg.Websites.Count} موقعًا؟" & vbCrLf &
                "راجع الصلاحيات والمسارات قبل التفعيل. سيُتحقق من حزم المتجر عند التطبيق. لن يتغير جدار الحماية الآن."
            If cfg.AllowRdp Then prompt &= vbCrLf & "يتضمن السماح بالاتصال بهذا الجهاز عبر RDP."
            If missing.Count > 0 Then prompt &= vbCrLf & $"مسارات مفقودة ({missing.Count})، عدّلها قبل التطبيق" & vbCrLf & String.Join(vbCrLf, missing.Take(5))
            If MessageBox.Show(Me, prompt, "استيراد من ملف موثوق فقط", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) <> MessageBoxResult.Yes Then Return
            UserVault.SaveSettings(cfg)
            LoadRules(cfg)
            ProfileReady = True
            FooterText.Text = "تم الاستيراد والحفظ. راجع القوائم قبل تفعيل الحماية."
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "تعذر الاستيراد")
        End Try
    End Sub
End Class
