Imports System.Linq
Imports System.IO
Imports System.Security.Cryptography
Imports System.Text.Json
Imports System.Windows
Imports System.Windows.Controls

Friend Module UserVault
    Private ReadOnly Folder As String = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetGuard71B8A4")
    Private Const PasswordFile As String = "login.dat"
    Private Const SettingsFile As String = "settings.dat"

    Private Sub Store(name As String, data As Byte(), Optional replace As Boolean = True)
        Directory.CreateDirectory(Folder)
        Dim temp = Path.Combine(Folder, Guid.NewGuid().ToString("N"))
        Try
            File.WriteAllBytes(temp, ProtectedData.Protect(data, Nothing, DataProtectionScope.CurrentUser))
            File.Move(temp, Path.Combine(Folder, name), replace)
        Finally
            If File.Exists(temp) Then File.Delete(temp)
        End Try
    End Sub

    Private Function ReadData(name As String) As Byte()
        Try
            Return ProtectedData.Unprotect(File.ReadAllBytes(Path.Combine(Folder, name)), Nothing, DataProtectionScope.CurrentUser)
        Catch ex As FileNotFoundException
            Return Nothing
        Catch ex As DirectoryNotFoundException
            Return Nothing
        End Try
    End Function

    Friend Sub SaveSettings(cfg As PolicyConfig)
        Store(SettingsFile, JsonSerializer.SerializeToUtf8Bytes(cfg))
    End Sub

    Friend Function SavedSettings() As PolicyConfig
        Dim data = ReadData(SettingsFile)
        If data Is Nothing Then Return Nothing
        Return JsonSerializer.Deserialize(Of PolicyConfig)(data)
    End Function

    Private Function Verifier(password As String, salt As Byte()) As Byte()
        Return Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32)
    End Function

    Private Sub SetPassword(password As String, replace As Boolean)
        Dim salt = RandomNumberGenerator.GetBytes(16)
        Store(PasswordFile, salt.Concat(Verifier(password, salt)).ToArray(), replace)
    End Sub

    Friend Function Authenticate(parent As Window, changing As Boolean) As Boolean
        Dim panel As New StackPanel With {.Margin = New Thickness(24)}
        Dim dialog As New Window With {.Title = "NetGuard", .Width = 410, .SizeToContent = SizeToContent.Height,
            .WindowStartupLocation = WindowStartupLocation.CenterScreen, .ResizeMode = ResizeMode.NoResize,
            .FlowDirection = FlowDirection.RightToLeft, .Content = panel, .FontSize = 15}
        If parent IsNot Nothing Then dialog.Owner = parent
        panel.Children.Add(New TextBlock With {.Text = If(changing, "تغيير كلمة المرور", "تسجيل الدخول"), .FontSize = 22, .FontWeight = FontWeights.Bold})
        panel.Children.Add(New TextBlock With {.Text = Environment.UserDomainName & "\" & Environment.UserName, .Margin = New Thickness(0,6,0,12)})
        Dim current = PasswordField(panel, If(changing, "كلمة المرور الحالية", "كلمة المرور"))
        Dim nextPass, repeat As PasswordBox
        nextPass = Nothing
        repeat = Nothing
        If changing Then
            nextPass = PasswordField(panel, "كلمة المرور الجديدة (8 أحرف على الأقل)")
            repeat = PasswordField(panel, "تأكيد كلمة المرور الجديدة")
        End If
        Dim feedback As New TextBlock With {.Foreground = Media.Brushes.Firebrick, .TextWrapping = TextWrapping.Wrap}
        panel.Children.Add(feedback)
        Dim submit As New Button With {.Content = If(changing, "حفظ", "دخول"), .IsDefault = True}
        panel.Children.Add(submit)
        panel.Children.Add(New Button With {.Content = "إلغاء", .IsCancel = True})
        AddHandler submit.Click,
            Sub(sender, args)
                Try
                    Dim data = ReadData(PasswordFile)
                    If data Is Nothing AndAlso Not changing AndAlso ReadData(SettingsFile) Is Nothing Then
                        SetPassword("123", False)
                        data = ReadData(PasswordFile)
                    End If
                    If data Is Nothing OrElse data.Length <> 48 Then Throw New InvalidDataException("تعذر قراءة بيانات الدخول.")
                    If Not CryptographicOperations.FixedTimeEquals(Verifier(current.Password, data.Take(16).ToArray()), data.Skip(16).ToArray()) Then
                        feedback.Text = "كلمة المرور غير صحيحة."
                        current.Clear()
                        Return
                    End If
                    If changing Then
                        If nextPass.Password.Trim().Length < 8 OrElse nextPass.Password <> repeat.Password Then
                            feedback.Text = "راجع طول كلمة المرور وتطابق الحقلين."
                            Return
                        End If
                        SetPassword(nextPass.Password, True)
                    End If
                    dialog.DialogResult = True
                Catch ex As Exception
                    feedback.Text = ex.Message
                End Try
            End Sub
        AddHandler dialog.Loaded, Sub() current.Focus()
        Return dialog.ShowDialog().GetValueOrDefault()
    End Function

    Private Function PasswordField(panel As StackPanel, title As String) As PasswordBox
        panel.Children.Add(New TextBlock With {.Text = title})
        Dim box As New PasswordBox With {.Padding = New Thickness(8), .Margin = New Thickness(0,4,0,12), .MaxLength = 256}
        panel.Children.Add(box)
        Return box
    End Function
End Module
