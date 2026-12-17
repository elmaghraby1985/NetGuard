Imports System.Collections.Generic
Imports System.Linq
Imports System.Windows
Imports System.Windows.Controls
Imports System.Windows.Data
Imports System.Windows.Media

Public Class StorePicker
    Inherits Window
    Private ReadOnly AllApps As List(Of AppRule)
    Private ReadOnly Grid As New DataGrid
    Private ReadOnly Search As New TextBox
    Private ReadOnly Filter As New ComboBox
    Private ReadOnly Details As New TextBox
    Public Property Chosen As AppRule

    Public Sub New(apps As List(Of AppRule))
        AllApps = If(apps, New List(Of AppRule)).OrderBy(Function(a) a.FileName).ToList()
        Title = "NetGuard | اختيار تطبيق مثبت"
        Width = 1000 : Height = 650 : MinWidth = 760 : MinHeight = 480
        WindowStartupLocation = WindowStartupLocation.CenterOwner
        FlowDirection = FlowDirection.RightToLeft
        FontFamily = New FontFamily("Segoe UI") : FontSize = 14
        Background = New SolidColorBrush(Color.FromRgb(241, 245, 248))
        Dim panel As New DockPanel With {.Margin = New Thickness(18)}
        Dim top As New StackPanel
        top.Children.Add(New TextBlock With {.Text = "التطبيقات المثبتة على الجهاز", .FontSize = 24, .FontWeight = FontWeights.Bold, .Foreground = New SolidColorBrush(Color.FromRgb(20, 46, 70))})
        top.Children.Add(New TextBlock With {.Text = "الحزم المسجلة لحساب التشغيل الحالي + اختصارات سطح المكتب التقليدية المتاحة. مصدر Store للتطبيق غير المغلف لا يمكن تأكيده من الاختصار وحده.", .TextWrapping = TextWrapping.Wrap, .Margin = New Thickness(0, 6, 0, 10)})
        Filter.Items.Add("الكل") : Filter.Items.Add("AppContainer") : Filter.Items.Add("PackagedDesktop") : Filter.Items.Add("Desktop")
        Filter.SelectedIndex = 0 : Filter.Margin = New Thickness(0, 0, 0, 6)
        Search.Margin = New Thickness(0, 0, 0, 10) : Search.Padding = New Thickness(8) : Search.ToolTip = "بحث بالاسم أو هوية الحزمة أو المسار"
        top.Children.Add(Filter) : top.Children.Add(Search)
        DockPanel.SetDock(top, Dock.Top) : panel.Children.Add(top)
        Dim bottom As New StackPanel
        Details.IsReadOnly = True : Details.TextWrapping = TextWrapping.Wrap : Details.AcceptsReturn = True : Details.Height = 130 : Details.VerticalScrollBarVisibility = ScrollBarVisibility.Auto : Details.FlowDirection = FlowDirection.LeftToRight
        bottom.Children.Add(Details)
        Dim buttons As New StackPanel With {.Orientation = Orientation.Horizontal, .Margin = New Thickness(0, 8, 0, 0)}
        Dim accept As New Button With {.Content = "اختيار التطبيق", .Padding = New Thickness(18, 8, 18, 8), .Background = New SolidColorBrush(Color.FromRgb(8, 127, 131)), .Foreground = Brushes.White, .IsDefault = True}
        Dim cancel As New Button With {.Content = "إلغاء", .Padding = New Thickness(18, 8, 18, 8), .IsCancel = True, .Margin = New Thickness(8, 0, 0, 0)}
        buttons.Children.Add(accept) : buttons.Children.Add(cancel) : bottom.Children.Add(buttons)
        DockPanel.SetDock(bottom, Dock.Bottom) : panel.Children.Add(bottom)
        Grid.AutoGenerateColumns = False : Grid.IsReadOnly = True : Grid.CanUserAddRows = False : Grid.SelectionMode = DataGridSelectionMode.Single : Grid.RowHeight = 34
        Grid.AlternatingRowBackground = New SolidColorBrush(Color.FromRgb(234, 241, 245))
        Grid.Columns.Add(New DataGridTextColumn With {.Header = "الاسم", .Binding = New Binding("FileName"), .Width = New DataGridLength(2, DataGridLengthUnitType.Star)})
        Grid.Columns.Add(New DataGridTextColumn With {.Header = "نوع التطبيق", .Binding = New Binding("AppKind"), .Width = New DataGridLength(1, DataGridLengthUnitType.Star)})
        Grid.Columns.Add(New DataGridTextColumn With {.Header = "الحزمة أو المسار", .Binding = New Binding("ExePath"), .Width = New DataGridLength(3, DataGridLengthUnitType.Star)})
        panel.Children.Add(Grid) : Content = panel
        AddHandler Search.TextChanged, Sub(sender, e) RefreshList()
        AddHandler Filter.SelectionChanged, Sub(sender, e) RefreshList()
        AddHandler Grid.SelectionChanged, AddressOf ShowDetails
        AddHandler accept.Click, AddressOf AcceptSelection
        AddHandler Grid.MouseDoubleClick, Sub(sender, e) AcceptSelection(sender, e)
        RefreshList()
    End Sub

    Private Sub RefreshList()
        Dim q = Search.Text.Trim()
        Dim kind = TryCast(Filter.SelectedItem, String)
        Grid.ItemsSource = AllApps.Where(Function(a) (kind = "الكل" OrElse kind = a.AppKind) AndAlso (a.FileName.Contains(q, StringComparison.OrdinalIgnoreCase) OrElse a.PackageFamilyName.Contains(q, StringComparison.OrdinalIgnoreCase) OrElse a.ExePath.Contains(q, StringComparison.OrdinalIgnoreCase))).ToList()
    End Sub

    Private Sub ShowDetails(sender As Object, e As SelectionChangedEventArgs)
        Dim a = TryCast(Grid.SelectedItem, AppRule)
        Details.Text = If(a Is Nothing, "", $"InstallLocation: {a?.InstallLocation}{Environment.NewLine}PackageFamilyName: {a?.PackageFamilyName}{Environment.NewLine}PackageFullName: {a?.PackageFullName}{Environment.NewLine}Executable Path: {a?.ExePath}{Environment.NewLine}App ID: {a?.AppId}{Environment.NewLine}Package SID: {a?.PackageSid}")
    End Sub

    Private Sub AcceptSelection(sender As Object, e As RoutedEventArgs)
        Dim a = TryCast(Grid.SelectedItem, AppRule)
        If a Is Nothing Then Return
        If a.AppKind = "AppContainer" AndAlso MessageBox.Show(Me, "سيتم السماح لكل التطبيقات داخل عائلة الحزمة المحددة، وليس ملف EXE منفردًا. هل تريد المتابعة؟", "تأكيد", MessageBoxButton.YesNo, MessageBoxImage.Question) <> MessageBoxResult.Yes Then Return
        Chosen = a
        DialogResult = True
    End Sub
End Class
