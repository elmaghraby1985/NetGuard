Imports System.Collections.ObjectModel
Imports System.ComponentModel
Imports System.IO
Imports System.Linq
Imports System.Threading.Tasks
Imports System.Net
Imports System.Net.Sockets
Imports System.Globalization
Imports System.Text.Json
Imports System.Collections.Generic
Imports System.Windows
Imports System.Windows.Controls
Imports System.Windows.Media
Imports Microsoft.Win32

Partial Public Class MainWindow
    Inherits Window

    Private ReadOnly Rules As New ObservableCollection(Of AppRule)
    Private ReadOnly Sites As New ObservableCollection(Of WebsiteRule)
    Private Busy As Boolean
    Private PreferredDns As Boolean = True
    Private SelectedApp As AppRule
    Private LastResult As EngineResult
    Private StatusKnown As Boolean
    Private ReadOnly DataRoot As String = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetGuard71B8A4")

    Public Sub New()
        InitializeComponent()
        AddHandler WebsiteModeCheck.Checked, AddressOf WebsiteModeChanged
        AddHandler WebsiteModeCheck.Unchecked, AddressOf WebsiteModeChanged
        RulesGrid.ItemsSource = Rules
        SitesGrid.ItemsSource = Sites
        ChromeCheck.IsChecked = BrowserInstalled("Google\Chrome\Application\chrome.exe")
        EdgeCheck.IsChecked = BrowserInstalled("Microsoft\Edge\Application\msedge.exe")
        AddHandler Rules.CollectionChanged, Sub(sender, e) CountText.Text = Rules.Count.ToString()
        AddHandler Loaded, AddressOf Window_Loaded
        AddHandler Closing, AddressOf Window_Closing
        RestoreButton.IsEnabled = False
        ApplyButton.IsEnabled = False
        ExportButton.IsEnabled = False
    End Sub

    Private ReadOnly AccountSid As String = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value
    Private ProfileReady As Boolean

    Private Function EditorSettings() As PolicyConfig
        Return New PolicyConfig With {.OwnerSid = AccountSid, .Rules = Rules.ToList(), .AllowPrinting = PrintingCheck.IsChecked.GetValueOrDefault(), .AllowRdp = RdpCheck.IsChecked.GetValueOrDefault(), .AllowDhcp = DhcpCheck.IsChecked.GetValueOrDefault(), .AllowDns = DnsCheck.IsChecked.GetValueOrDefault() OrElse WebsiteModeCheck.IsChecked.GetValueOrDefault(), .Websites = Sites.ToList(), .WebsiteMode = WebsiteModeCheck.IsChecked.GetValueOrDefault(), .Chrome = ChromeCheck.IsChecked.GetValueOrDefault(), .Edge = EdgeCheck.IsChecked.GetValueOrDefault()}
    End Function

    Private Sub ChangePassword_Click(sender As Object, e As RoutedEventArgs)
        If UserVault.Authenticate(Me, True) Then MessageBox.Show(Me, "تم تغيير كلمة المرور.")
    End Sub

    Private Function SaveProfile() As Boolean
        Try
            UserVault.SaveSettings(EditorSettings())
            Return True
        Catch ex As Exception
            MessageBox.Show(Me, "تعذر حفظ اختيارات الحساب. " & ex.Message)
            Return False
        End Try
    End Function

    Private Sub SaveProfile_Click(sender As Object, e As RoutedEventArgs)
        If SaveProfile() Then
            ProfileReady = True
            FooterText.Text = "حُفظت الاختيارات لهذا الحساب دون تغيير حماية الجهاز."
        End If
    End Sub

    Private Sub Points_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim prefix = "point-" & AccountSid & "_"
            Dim files = Directory.GetFiles(DataRoot, prefix & "*.json").OrderByDescending(Function(f) f).ToArray()
            Dim panel As New StackPanel With {.Margin = New Thickness(18)}
            Dim dlg As New Window With {.Owner = Me, .Title = "نقاط الاسترجاع", .WindowStartupLocation = WindowStartupLocation.CenterOwner,
                .Width = 510, .SizeToContent = SizeToContent.Height, .FlowDirection = FlowDirection.RightToLeft, .Content = panel}
            panel.Children.Add(New TextBlock With {.Text = "اختر إعدادات سابقة لمراجعتها. اضغط تفعيل / تحديث الحماية بعد المراجعة لتطبيقها على الجهاز. للرجوع إلى ما قبل أول تفعيل استخدم استعادة الوضع الأصلي.", .TextWrapping = TextWrapping.Wrap})
            Dim points As New ListBox With {.Height = 220, .Margin = New Thickness(0,12,0,12), .FlowDirection = FlowDirection.LeftToRight}
            For Each f In files
                Dim stamp = Path.GetFileNameWithoutExtension(f).Substring(prefix.Length)
                points.Items.Add(stamp.Substring(0,10) & "   " & stamp.Substring(11,8).Replace("-", ":") & "   " & stamp.Substring(20))
            Next
            panel.Children.Add(points)
            Dim preview As New Button With {.Content = If(files.Length = 0, "لا توجد إعدادات سابقة لهذا الحساب", "تحميل للمراجعة"), .IsEnabled = files.Length > 0}
            panel.Children.Add(preview)
            panel.Children.Add(New Button With {.Content = "إغلاق", .IsCancel = True})
            AddHandler preview.Click, Sub()
                                          If points.SelectedIndex >= 0 Then dlg.DialogResult = True
                                      End Sub
            If Not dlg.ShowDialog().GetValueOrDefault() Then Return
            Dim saved = JsonSerializer.Deserialize(Of PolicyConfig)(File.ReadAllText(files(points.SelectedIndex)))
            If Not String.IsNullOrEmpty(saved.OwnerSid) AndAlso saved.OwnerSid <> AccountSid Then Throw New InvalidDataException()
            LoadRules(saved)
            MessageBox.Show(Me, "تم تحميل النقطة للمراجعة فقط. اضغط تفعيل / تحديث الحماية لإعادة تطبيق القواعد.")
        Catch ex As Exception
            MessageBox.Show(Me, "تعذر فتح نقطة الاسترجاع. " & ex.Message)
        End Try
    End Sub

    Private Sub WebsiteModeChanged(sender As Object, e As RoutedEventArgs)
        Dim filtering = WebsiteModeCheck.IsChecked.GetValueOrDefault()
        If filtering Then PreferredDns = DnsCheck.IsChecked.GetValueOrDefault()
        DnsCheck.IsChecked = filtering OrElse PreferredDns
        DnsCheck.IsEnabled = Not filtering
    End Sub

    Private Async Sub Window_Loaded(sender As Object, e As RoutedEventArgs)
        RemoveHandler Loaded, AddressOf Window_Loaded
        UserLabel.Text = System.Security.Principal.WindowsIdentity.GetCurrent().Name
        SetBusy(True, "جارٍ تأمين النسخة الأصلية…")
        Try
            Dim backup = Await FirewallClient.ExecuteAsync("EnsureBackup")
            If Not backup.Ok Then Throw New IOException(backup.Message)
            BackupPathLabel.Text = "نسخة الجهاز المحفوظة في " & Path.Combine(DataRoot, "Firewall-Original.wfw")
        Catch ex As Exception
            BackupPathLabel.Text = "تعذر تأمين النسخة الأصلية. " & ex.Message
        End Try
        SetBusy(False)
        Await PerformAsync("Status")
        Try
            Dim saved = UserVault.SavedSettings()
            If saved Is Nothing AndAlso LastResult?.Config IsNot Nothing Then
                Dim active = LastResult.Config
                If active.OwnerSid = AccountSid Then
                    saved = active
                ElseIf String.IsNullOrEmpty(active.OwnerSid) Then
                    saved = JsonSerializer.Deserialize(Of PolicyConfig)(JsonSerializer.Serialize(active))
                    saved.AllowPrinting = True
                    saved.AllowRdp = True
                End If
            End If
            LoadRules(saved)
            ProfileReady = StatusKnown OrElse saved IsNot Nothing
        Catch ex As Exception
            MessageBox.Show(Me, "تعذر تحميل اختيارات الحساب. " & ex.Message)
        End Try
    End Sub

    Private Sub Window_Closing(sender As Object, e As CancelEventArgs)
        If Busy Then
            e.Cancel = True
            MessageBox.Show(Me, "توجد عملية جارية لتعديل أو فحص جدار الحماية. لا تغلق البرنامج أثناء تنفيذها.", "NetGuard", MessageBoxButton.OK, MessageBoxImage.Warning)
        ElseIf ProfileReady AndAlso Not SaveProfile() Then
            e.Cancel = MessageBox.Show(Me, "إغلاق دون حفظ؟", "NetGuard", MessageBoxButton.YesNo) <> MessageBoxResult.Yes
        End If
    End Sub

    Private Sub SetBusy(value As Boolean, Optional message As String = "جاهز")
        Busy = value
        MainPanel.IsEnabled = Not value
        RefreshButton.IsEnabled = Not value
        BusyBar.Visibility = If(value, Visibility.Visible, Visibility.Collapsed)
        FooterText.Text = message
        ApplyButton.IsEnabled = Not value AndAlso StatusKnown AndAlso (LastResult Is Nothing OrElse (Not LastResult.Pending AndAlso (Not LastResult.HasBackup OrElse LastResult.Config IsNot Nothing)))
        RestoreButton.IsEnabled = Not value AndAlso LastResult IsNot Nothing AndAlso LastResult.HasBackup
        ExportButton.IsEnabled = Not value AndAlso StatusKnown
    End Sub

    Private Sub LoadRules(cfg As PolicyConfig)
        If cfg Is Nothing Then Return
        Rules.Clear()
        For Each entry In cfg.Rules
            Rules.Add(entry)
        Next
        Sites.Clear()
        If cfg.Websites IsNot Nothing Then
            For Each site In cfg.Websites
                Sites.Add(site)
            Next
        End If
        WebsiteModeCheck.IsChecked = cfg.WebsiteMode
        ChromeCheck.IsChecked = cfg.Chrome
        EdgeCheck.IsChecked = cfg.Edge
        ClearSiteEditor()
        DhcpCheck.IsChecked = cfg.AllowDhcp
        PrintingCheck.IsChecked = cfg.AllowPrinting
        RdpCheck.IsChecked = cfg.AllowRdp
        PreferredDns = cfg.AllowDns
        DnsCheck.IsChecked = cfg.AllowDns OrElse cfg.WebsiteMode
        ClearEditor()
    End Sub

    Private Sub Present(result As EngineResult)
        LastResult = result
        StatusKnown = result.Ok
        BackupText.Text = If(result.HasBackup, "متوفرة", "لا توجد")
        If Not result.Ok Then
            StatusText.Text = "تعذر تأكيد الحالة"
            StatusText.Foreground = Brushes.Firebrick
            StatusDetail.Text = "راجع التفاصيل وسجل العمليات."
            DetailBox.Text = result.Message
        ElseIf result.Verified Then
            StatusText.Text = "الحماية مفعلة"
            StatusText.Foreground = New SolidColorBrush(Color.FromRgb(8, 127, 131))
            StatusDetail.Text = "ملفات Firewall وقواعد السماح وإعدادات المواقع المخزنة مطابقة عند الفحص الأخير. اختبر الاتصال والمتصفح عمليًا."
            DetailBox.Text = result.Details
        ElseIf result.HasBackup Then
            StatusText.Text = "الحماية غير مؤكدة"
            StatusText.Foreground = Brushes.DarkOrange
            StatusDetail.Text = If(result.Pending, "عملية سابقة غير مكتملة. استخدم الاستعادة.", "توجد نسخة استعادة لكن السياسة الحالية لا تطابق القائمة المعتمدة.")
            DetailBox.Text = result.Details
        Else
            StatusText.Text = "غير مُدارة بواسطة NetGuard"
            StatusText.Foreground = New SolidColorBrush(Color.FromRgb(82, 107, 128))
            StatusDetail.Text = "تُعرض سياسة Windows الحالية؛ لا يعني ذلك أن الإنترنت مفتوح."
            DetailBox.Text = result.Details
        End If
    End Sub

    Private Async Function PerformAsync(action As String, Optional payload As Object = Nothing, Optional reload As Boolean = False) As Task
        If Busy Then Return
        SetBusy(True, "جارٍ تنفيذ العملية وفحص جدار الحماية…")
        Dim errorText As String = Nothing
        Try
            Dim result = Await FirewallClient.ExecuteAsync(action, payload)
            Present(result)
            If result.Ok Then
                If reload Then
                    LoadRules(result.Config)
                    ProfileReady = SaveProfile()
                End If
                If action = "Restore" Then
                    ' Keep the user's editable profile even after removing machine protection.
                    StatusText.Text = If(result.RestoreVerified, "تمت مطابقة الاستعادة", "تمت الاستعادة - تحقق محدود")
                    StatusDetail.Text = "أغلق جميع نوافذ Chrome وEdge وأعد تشغيلهما. راجع التفاصيل واختبر الإنترنت."
                    MessageBox.Show(Me, "تمت استعادة النسخ المتاحة." & Environment.NewLine & If(result.RestoreVerified, "تمت مطابقة إعدادات Firewall التي يعدلها البرنامج.", "لا تتوفر مقارنة كاملة مع إعدادات الإصدار القديم أو النسخ الأصلية.") & Environment.NewLine & "أغلق المتصفحات تمامًا وأعد تشغيلها. تم الاحتفاظ بنسخ الاستعادة في مجلد بيانات البرنامج." & Environment.NewLine & "اختبر الاتصال؛ نجاح استعادة السياسة لا يعني ضمان اتصال الإنترنت.", "نتيجة الاستعادة", MessageBoxButton.OK, MessageBoxImage.Information)
                End If
                FooterText.Text = If(action = "Status", "اكتمل فحص الحالة", "اكتملت العملية")
            Else
                errorText = result.Message
            End If
        Catch ex As Exception
            StatusKnown = False
            StatusText.Text = "تعذر تأكيد الحالة"
            StatusText.Foreground = Brushes.Firebrick
            StatusDetail.Text = "راجع سجل الأخطاء أو استخدم نسخة الاستعادة إن وجدت."
            errorText = ex.Message
        End Try
        If errorText IsNot Nothing Then
            ' Requery after errors: the original policy may have been restored, or recovery may be needed.
            If action <> "Status" Then
                Try
                    Dim refreshed = Await FirewallClient.ExecuteAsync("Status")
                    Present(refreshed)
                Catch
                    StatusKnown = False
                End Try
            End If
            ScanDetails.IsExpanded = True
            DetailBox.Text = errorText & Environment.NewLine & DetailBox.Text
            MessageBox.Show(Me, errorText, "تعذر إكمال العملية", MessageBoxButton.OK, MessageBoxImage.Error)
        End If
        SetBusy(False, If(errorText Is Nothing, "اكتملت العملية", "راجع نتائج الفحص"))
    End Function

    Private Sub Browse_Click(sender As Object, e As RoutedEventArgs)
        Dim dialog As New OpenFileDialog With {.Title = "اختر البرنامج المسموح له", .Filter = "Executable files (*.exe)|*.exe", .CheckFileExists = True, .Multiselect = False}
        If dialog.ShowDialog(Me).GetValueOrDefault() Then
            SetSelectedApp(Nothing)
            ExeBox.Text = dialog.FileName
        End If
    End Sub

    Private Shared Function RuleIdentity(entry As AppRule) As String
        If entry.AppKind = "AppContainer" Then Return entry.PackageFamilyName
        If entry.AppKind = "PackagedDesktop" Then Return entry.PackageFamilyName & "!" & entry.AppId
        Return entry.ExePath
    End Function

    Private Sub SetSelectedApp(entry As AppRule)
        SelectedApp = entry
        ExeBox.IsReadOnly = entry IsNot Nothing AndAlso Not String.IsNullOrWhiteSpace(entry.PackageFamilyName)
        IdentityText.Text = If(entry Is Nothing, "", If(entry.AppKind = "AppContainer", "قاعدة لكل عائلة الحزمة: " & entry.PackageFamilyName, If(entry.AppKind = "PackagedDesktop", "إعادة اكتشاف المسار عند التطبيق: " & entry.PackageFamilyName, entry.DisplayName)))
    End Sub

    Private Async Sub Store_Click(sender As Object, e As RoutedEventArgs)
        SetBusy(True, "جارٍ اكتشاف التطبيقات المثبتة...")
        Try
            Dim result = Await FirewallClient.ExecuteAsync("DiscoverApps")
            If Not result.Ok Then Throw New InvalidOperationException(result.Message)
            Dim picker As New StorePicker(result.Apps) With {.Owner = Me}
            If picker.ShowDialog().GetValueOrDefault() AndAlso picker.Chosen IsNot Nothing Then
                Dim entry = picker.Chosen
                RulesGrid.SelectedItem = Nothing
                SetSelectedApp(entry)
                ExeBox.Text = entry.ExePath
                IpBox.Clear()
                PortBox.Clear()
                ProtocolBox.SelectedIndex = 2
                FooterText.Text = "حدد الوجهة والمنفذ ثم اضغط إضافة."
            End If
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "اكتشاف التطبيقات", MessageBoxButton.OK, MessageBoxImage.Error)
        Finally
            SetBusy(False)
        End Try
    End Sub

    Private Function ReadEditor() As AppRule
        Dim p = ExeBox.Text.Trim().Trim(""""c)
        If SelectedApp IsNot Nothing AndAlso Not String.IsNullOrWhiteSpace(SelectedApp.PackageFamilyName) Then
            p = SelectedApp.ExePath
        Else
        If String.IsNullOrWhiteSpace(p) OrElse Not Path.IsPathFullyQualified(p) OrElse p.StartsWith("\\", StringComparison.Ordinal) Then Throw New ArgumentException("اختر المسار الكامل لبرنامج محلي.")
        p = Path.GetFullPath(p)
        If Not File.Exists(p) OrElse Not p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) Then Throw New ArgumentException("ملف EXE غير موجود.")
        End If
        Dim proto = CStr(DirectCast(ProtocolBox.SelectedItem, ComboBoxItem).Content)
        Dim address = IpBox.Text.Trim()
        If String.IsNullOrWhiteSpace(address) OrElse address.Equals("Any", StringComparison.OrdinalIgnoreCase) Then
            address = "Any"
        Else
            Dim parts = address.Split("/"c)
            Dim parsed As IPAddress = Nothing
            If parts.Length > 2 OrElse parts(0).Contains("%"c) OrElse Not IPAddress.TryParse(parts(0), parsed) Then Throw New ArgumentException("أدخل عنوان IPv4 أو IPv6 صحيحًا، أو شبكة CIDR.")
            address = parsed.ToString()
            If parts.Length = 2 Then
                Dim bits As Integer
                Dim max = If(parsed.AddressFamily = AddressFamily.InterNetwork, 32, 128)
                If Not Integer.TryParse(parts(1), bits) OrElse bits < 0 OrElse bits > max Then Throw New ArgumentException("بادئة CIDR غير صالحة.")
                address &= "/" & bits.ToString()
            End If
        End If
        Dim portText = PortBox.Text.Trim()
        If String.IsNullOrWhiteSpace(portText) OrElse portText.Equals("Any", StringComparison.OrdinalIgnoreCase) Then
            portText = "Any"
        Else
            Dim port As Integer
            If proto = "Any" OrElse Not Integer.TryParse(portText, port) OrElse port < 1 OrElse port > 65535 Then Throw New ArgumentException("حدد TCP أو UDP ومنفذًا بين 1 و65535، أو اتركه فارغًا.")
            portText = port.ToString()
        End If
        Dim entry As New AppRule With {.ExePath = p, .Protocol = proto, .RemoteAddress = address, .RemotePort = portText}
        If SelectedApp IsNot Nothing AndAlso (Not String.IsNullOrWhiteSpace(SelectedApp.PackageFamilyName) OrElse String.Equals(p, SelectedApp.ExePath, StringComparison.OrdinalIgnoreCase)) Then
            entry.DisplayName = SelectedApp.DisplayName
            entry.AppKind = SelectedApp.AppKind
            entry.InstallLocation = SelectedApp.InstallLocation
            entry.PackageFamilyName = SelectedApp.PackageFamilyName
            entry.PackageFullName = SelectedApp.PackageFullName
            entry.AppId = SelectedApp.AppId
            entry.PackageSid = SelectedApp.PackageSid
        End If
        Return entry
    End Function

    Private Function HasDuplicate(entry As AppRule, Optional excluded As AppRule = Nothing) As Boolean
        Return Rules.Any(Function(r) r IsNot excluded AndAlso String.Equals(RuleIdentity(r), RuleIdentity(entry), StringComparison.OrdinalIgnoreCase) AndAlso r.Protocol = entry.Protocol AndAlso r.RemoteAddress = entry.RemoteAddress AndAlso r.RemotePort = entry.RemotePort)
    End Function

    Private Sub Add_Click(sender As Object, e As RoutedEventArgs)
        Try
            If Rules.Count >= 100 Then Throw New ArgumentException("الحد الأقصى 100 قاعدة.")
            Dim entry = ReadEditor()
            If HasDuplicate(entry) Then Throw New ArgumentException("القاعدة موجودة بالفعل.")
            Rules.Add(entry)
            ClearEditor()
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "مراجعة البيانات", MessageBoxButton.OK, MessageBoxImage.Warning)
        End Try
    End Sub

    Private Sub Edit_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim old = TryCast(RulesGrid.SelectedItem, AppRule)
            If old Is Nothing Then Throw New ArgumentException("حدد القاعدة المطلوب تعديلها من الجدول.")
            Dim entry = ReadEditor()
            If HasDuplicate(entry, old) Then Throw New ArgumentException("القاعدة موجودة بالفعل.")
            Rules(Rules.IndexOf(old)) = entry
            ClearEditor()
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "مراجعة البيانات", MessageBoxButton.OK, MessageBoxImage.Warning)
        End Try
    End Sub

    Private Sub Delete_Click(sender As Object, e As RoutedEventArgs)
        Dim selected = TryCast(RulesGrid.SelectedItem, AppRule)
        If selected Is Nothing Then Return
        If MessageBox.Show(Me, "حذف القاعدة المحددة من القائمة؟", "تأكيد", MessageBoxButton.YesNo, MessageBoxImage.Question) = MessageBoxResult.Yes Then
            Rules.Remove(selected)
            ClearEditor()
        End If
    End Sub

    Private Sub RulesGrid_SelectionChanged(sender As Object, e As SelectionChangedEventArgs)
        Dim selected = TryCast(RulesGrid.SelectedItem, AppRule)
        If selected Is Nothing Then Return
        SetSelectedApp(selected)
        ExeBox.Text = selected.ExePath
        IpBox.Text = If(selected.RemoteAddress = "Any", "", selected.RemoteAddress)
        PortBox.Text = If(selected.RemotePort = "Any", "", selected.RemotePort)
        ProtocolBox.SelectedIndex = If(selected.Protocol = "TCP", 0, If(selected.Protocol = "UDP", 1, 2))
    End Sub

    Private Sub ClearEditor()
        RulesGrid.SelectedItem = Nothing
        SetSelectedApp(Nothing)
        ExeBox.Clear()
        IpBox.Clear()
        PortBox.Clear()
        ProtocolBox.SelectedIndex = 0
    End Sub

    Private Sub Clear_Click(sender As Object, e As RoutedEventArgs)
        ClearEditor()
    End Sub

    Private Async Sub Refresh_Click(sender As Object, e As RoutedEventArgs)
        Await PerformAsync("Status")
    End Sub

    Private Async Sub Apply_Click(sender As Object, e As RoutedEventArgs)
        If Rules.Count = 0 AndAlso Not WebsiteModeCheck.IsChecked.GetValueOrDefault() Then
            MessageBox.Show(Me, "أضف برنامجًا أو فعّل قائمة المواقع قبل التفعيل.", "NetGuard", MessageBoxButton.OK, MessageBoxImage.Warning)
            Return
        End If
        If WebsiteModeCheck.IsChecked.GetValueOrDefault() AndAlso (Not Sites.Any(Function(x) x.Enabled) OrElse (Not ChromeCheck.IsChecked.GetValueOrDefault() AndAlso Not EdgeCheck.IsChecked.GetValueOrDefault())) Then
            MessageBox.Show(Me, "اختر متصفحًا واحدًا على الأقل وموقعًا نشطًا.", "NetGuard", MessageBoxButton.OK, MessageBoxImage.Warning)
            Return
        End If
        Dim warning = "سيتم تعطيل قواعد السماح المحلية الحالية وحظر الاتصالات الواردة والصادرة افتراضيًا، باستثناء القائمة وخدمات النظام التي اخترتها." & Environment.NewLine & "قد ينقطع AnyDesk وRDP والطباعة الشبكية والإنترنت وخدمات Windows. تأكد أنك أمام الجهاز وأن لديك وسيلة استعادة محلية." & Environment.NewLine & "عند تفعيل المواقع سيتم تعديل سياسات المتصفحات لجميع المستخدمين المحليين. أغلق المتصفحات وأعد فتحها بعد التطبيق." & Environment.NewLine & "هل تريد المتابعة؟"
        If WebsiteModeCheck.IsChecked.GetValueOrDefault() AndAlso Rules.Any(Function(x) x.AppKind = "AppContainer" OrElse x.AppKind = "PackagedDesktop") Then
            warning &= Environment.NewLine & "فلترة المواقع لا تتحكم في تصفح الويب داخل تطبيقات Store المسموحة؛ لا تسمح بتطبيقات تتضمن متصفحًا غير معتمد إذا أردت حظر المواقع الأخرى."
        End If
        If RdpCheck.IsChecked.GetValueOrDefault() Then
            warning = "ستسمح لأجهزة الشبكة الفرعية المحلية بمحاولة تسجيل الدخول إلى هذا الجهاز عبر RDP على الشبكات الخاصة وشبكات المجال." & Environment.NewLine & warning
        End If
        If MessageBox.Show(Me, warning, "تأكيد تفعيل العزل", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) <> MessageBoxResult.Yes Then Return
        Dim cfg = EditorSettings()
        Await PerformAsync("Apply", cfg, True)
    End Sub

    Private Async Sub Restore_Click(sender As Object, e As RoutedEventArgs)
        If MessageBox.Show(Me, "استعادة إعدادات Firewall وسياسات المتصفحات الأصلية؟ سيتم إلغاء كل التعديلات اللاحقة على هذه السياسة.", "تأكيد الاستعادة", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) <> MessageBoxResult.Yes Then Return
        Await PerformAsync("Restore")
    End Sub

    Private Async Sub Export_Click(sender As Object, e As RoutedEventArgs)
        Dim dialog As New SaveFileDialog With {.Title = "حفظ نسخة احتياطية من السياسة الأصلية أو الحالية", .Filter = "Windows Firewall Policy (*.wfw)|*.wfw", .DefaultExt = ".wfw", .AddExtension = True, .FileName = "NetGuard-backup-" & DateTime.Now.ToString("yyyyMMdd-HHmmss") & ".wfw"}
        If Not dialog.ShowDialog(Me).GetValueOrDefault() Then Return
        If File.Exists(dialog.FileName) Then
            MessageBox.Show(Me, "اختر اسمًا جديدًا؛ لا يستبدل البرنامج النسخ الاحتياطية الموجودة.", "NetGuard", MessageBoxButton.OK, MessageBoxImage.Warning)
            Return
        End If
        Await PerformAsync("Export", New With {.Destination = dialog.FileName})
    End Sub

    Private Sub OpenLog_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim logPath = Path.Combine(DataRoot, "operations.log")
            Dim logText = If(File.Exists(logPath), File.ReadAllText(logPath), "لا توجد عمليات مسجلة بعد.")
            Dim text As New TextBox With {.Text = logText, .IsReadOnly = True, .AcceptsReturn = True, .TextWrapping = TextWrapping.Wrap, .VerticalScrollBarVisibility = ScrollBarVisibility.Auto, .HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, .FontFamily = New FontFamily("Consolas"), .Margin = New Thickness(12), .FlowDirection = FlowDirection.LeftToRight}
            Dim win As New Window With {.Owner = Me, .Title = "NetGuard | سجل العمليات", .Width = 850, .Height = 520, .WindowStartupLocation = WindowStartupLocation.CenterOwner, .Content = text}
            win.ShowDialog()
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "NetGuard", MessageBoxButton.OK, MessageBoxImage.Error)
        End Try
    End Sub

    Private Shared Function BrowserInstalled(relativePath As String) As Boolean
        For Each folder In {Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)}
            If Not String.IsNullOrWhiteSpace(folder) AndAlso File.Exists(Path.Combine(folder, relativePath)) Then Return True
        Next
        Return False
    End Function

    Private Function NormalizeSite(entry As WebsiteRule) As WebsiteRule
        If entry Is Nothing Then Throw New ArgumentException("بيانات موقع غير صالحة.")
        Dim hostName = New IdnMapping().GetAscii(If(entry.Host, "").Trim().TrimEnd("."c)).ToLowerInvariant()
        If hostName.Length > 253 OrElse Not hostName.Contains("."c) OrElse Uri.CheckHostName(hostName) <> UriHostNameType.Dns OrElse Not System.Text.RegularExpressions.Regex.IsMatch(hostName, "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$") Then Throw New ArgumentException("أدخل نطاقًا صحيحًا مثل example.com دون https أو مسار أو نجمة.")
        Dim title = If(entry.Name, "").Trim()
        If title.Length > 100 Then Throw New ArgumentException("اسم الموقع أطول من 100 حرف.")
        Return New WebsiteRule With {.Name = If(title = "", hostName, title), .Host = hostName, .IncludeSubdomains = entry.IncludeSubdomains, .Enabled = entry.Enabled}
    End Function

    Private Function ReadSite() As WebsiteRule
        Return NormalizeSite(New WebsiteRule With {.Name = SiteNameBox.Text, .Host = SiteHostBox.Text, .IncludeSubdomains = SubdomainCheck.IsChecked.GetValueOrDefault(), .Enabled = SiteEnabledCheck.IsChecked.GetValueOrDefault()})
    End Function

    Private Sub ClearSiteEditor()
        SitesGrid.SelectedItem = Nothing
        SiteNameBox.Clear()
        SiteHostBox.Clear()
        SubdomainCheck.IsChecked = True
        SiteEnabledCheck.IsChecked = True
    End Sub

    Private Sub ClearSite_Click(sender As Object, e As RoutedEventArgs)
        ClearSiteEditor()
    End Sub

    Private Sub SitesGrid_SelectionChanged(sender As Object, e As SelectionChangedEventArgs)
        Dim entry = TryCast(SitesGrid.SelectedItem, WebsiteRule)
        If entry Is Nothing Then Return
        SiteNameBox.Text = entry.Name
        SiteHostBox.Text = entry.Host
        SubdomainCheck.IsChecked = entry.IncludeSubdomains
        SiteEnabledCheck.IsChecked = entry.Enabled
    End Sub

    Private Sub AddSite_Click(sender As Object, e As RoutedEventArgs)
        Try
            If Sites.Count >= 500 Then Throw New ArgumentException("الحد الأقصى 500 موقع.")
            Dim entry = ReadSite()
            If Sites.Any(Function(x) x.Host = entry.Host) Then Throw New ArgumentException("النطاق موجود بالفعل.")
            Sites.Add(entry)
            ClearSiteEditor()
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "مراجعة المواقع", MessageBoxButton.OK, MessageBoxImage.Warning)
        End Try
    End Sub

    Private Sub EditSite_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim old = TryCast(SitesGrid.SelectedItem, WebsiteRule)
            If old Is Nothing Then Return
            Dim entry = ReadSite()
            If Sites.Any(Function(x) x IsNot old AndAlso x.Host = entry.Host) Then Throw New ArgumentException("النطاق موجود بالفعل.")
            Sites(Sites.IndexOf(old)) = entry
            ClearSiteEditor()
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "مراجعة المواقع", MessageBoxButton.OK, MessageBoxImage.Warning)
        End Try
    End Sub

    Private Sub ToggleSite_Click(sender As Object, e As RoutedEventArgs)
        Dim entry = TryCast(SitesGrid.SelectedItem, WebsiteRule)
        If entry Is Nothing Then Return
        entry.Enabled = Not entry.Enabled
        SitesGrid.Items.Refresh()
        SiteEnabledCheck.IsChecked = entry.Enabled
    End Sub

    Private Sub DeleteSite_Click(sender As Object, e As RoutedEventArgs)
        Dim entry = TryCast(SitesGrid.SelectedItem, WebsiteRule)
        If entry Is Nothing Then Return
        If MessageBox.Show(Me, "حذف الموقع المحدد؟", "تأكيد", MessageBoxButton.YesNo, MessageBoxImage.Question) = MessageBoxResult.Yes Then
            Sites.Remove(entry)
            ClearSiteEditor()
        End If
    End Sub

    Private Sub ExportSites_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim d As New SaveFileDialog With {.Filter = "JSON (*.json)|*.json", .FileName = "NetGuard-sites.json"}
            If d.ShowDialog(Me).GetValueOrDefault() Then File.WriteAllText(d.FileName, JsonSerializer.Serialize(Sites.ToList(), New JsonSerializerOptions With {.WriteIndented = True}))
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message)
        End Try
    End Sub

    Private Sub ImportSites_Click(sender As Object, e As RoutedEventArgs)
        Try
            Dim d As New OpenFileDialog With {.Filter = "JSON (*.json)|*.json"}
            If Not d.ShowDialog(Me).GetValueOrDefault() Then Return
            If New FileInfo(d.FileName).Length > 1000000 Then Throw New ArgumentException("ملف كبير جدًا.")
            Dim incoming = JsonSerializer.Deserialize(Of List(Of WebsiteRule))(File.ReadAllText(d.FileName))
            If incoming Is Nothing OrElse incoming.Count > 500 Then Throw New ArgumentException("قائمة غير صالحة.")
            Dim clean = incoming.Select(Function(x) NormalizeSite(x)).ToList()
            If clean.Select(Function(x) x.Host).Distinct().Count() <> clean.Count Then Throw New ArgumentException("توجد نطاقات مكررة.")
            If MessageBox.Show(Me, "استبدال قائمة المواقع الحالية؟", "تأكيد", MessageBoxButton.YesNo, MessageBoxImage.Question) <> MessageBoxResult.Yes Then Return
            Sites.Clear()
            For Each entry In clean
                Sites.Add(entry)
            Next
            ClearSiteEditor()
        Catch ex As Exception
            MessageBox.Show(Me, ex.Message, "استيراد المواقع", MessageBoxButton.OK, MessageBoxImage.Warning)
        End Try
    End Sub
End Class
