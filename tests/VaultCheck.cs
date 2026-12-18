using System;
using System.IO;
using System.Reflection;
using System.Windows;
class Check {
    [STAThread]
    static void Main() {
        var asm = Assembly.LoadFrom(Path.GetFullPath("check/NetGuard.dll"));
        var vault = asm.GetType("NetGuard.UserVault", true);
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetGuard71B8A4");
        if (Directory.Exists(dir)) throw new Exception("Refusing to use an existing profile");
        object Call(string name, params object[] args) =>
            vault.GetMethod(name, BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public).Invoke(null, args);
        Call("SetPassword", "test-value", false);
        var raw = (byte[])Call("ReadData","login.dat");
        var hash = (byte[])Call("Verifier","test-value", raw[..16]);
        if (!raw.AsSpan(16).SequenceEqual(hash)) throw new Exception("Password check failed");
        Call("SetPassword", "new-test-value", true);
        if (raw.AsSpan().SequenceEqual((byte[])Call("ReadData","login.dat"))) throw new Exception("Password unchanged");
        var cfg = Activator.CreateInstance(asm.GetType("NetGuard.PolicyConfig",true));
        var flag = cfg.GetType().GetProperty("AllowRdp");
        flag.SetValue(cfg,true);
        Call("SaveSettings",cfg);
        if (!(bool)flag.GetValue(Call("SavedSettings"))) throw new Exception("Profile roundtrip failed");
        var app = (Application)Activator.CreateInstance(asm.GetType("NetGuard.App",true));
        app.GetType().GetMethod("InitializeComponent").Invoke(app,null);
        var field = (System.Windows.Controls.PasswordBox)Call("PasswordField", new System.Windows.Controls.StackPanel(), "Password");
        if (field.MaxLength != 0) throw new Exception("Password input is capped");
        foreach (var value in new[] { "7", new string('a', 512) }) {
            field.Password = value;
            Call("SetPassword", field.Password, true);
            var saved = (byte[])Call("ReadData","login.dat");
            var expected = (byte[])Call("Verifier",value,saved[..16]);
            if (!saved.AsSpan(16).SequenceEqual(expected)) throw new Exception("Password was truncated");
        }
        var window = (Window)Activator.CreateInstance(asm.GetType("NetGuard.MainWindow",true));
        var type = window.GetType();
        cfg.GetType().GetProperty("OwnerSid").SetValue(cfg,"old-owner");
        var rules = (System.Collections.IList)cfg.GetType().GetProperty("Rules").GetValue(cfg);
        var rule = Activator.CreateInstance(asm.GetType("NetGuard.AppRule",true));
        rule.GetType().GetProperty("ExePath").SetValue(rule,@"C:\Apps\Test.exe");
        rule.GetType().GetProperty("FirewallRuleName").SetValue(rule,"old-rule");
        rules.Add(rule);
        var export = type.GetMethod("TransferData", BindingFlags.NonPublic | BindingFlags.Static);
        var import = type.GetMethod("ReadTransfer", BindingFlags.NonPublic | BindingFlags.Instance);
        var data = (byte[])export.Invoke(null,new[]{cfg});
        var json = System.Text.Encoding.UTF8.GetString(data);
        if (json.Contains("old-owner") || json.Contains("old-rule")) throw new Exception("Local ID exported");
        var roundtrip = import.Invoke(window,new object[]{data});
        if (!(bool)flag.GetValue(roundtrip) || ((System.Collections.IList)cfg.GetType().GetProperty("Rules").GetValue(roundtrip)).Count != 1) throw new Exception("Transfer failed");
        try {
            import.Invoke(window,new object[]{System.Text.Encoding.UTF8.GetBytes(json.Replace("TCP","BAD"))});
            throw new Exception("Invalid protocol accepted");
        } catch(TargetInvocationException ex) when (ex.InnerException is InvalidDataException) {}
        foreach (var id in new[]{"RdpCheck","PrintingCheck","DnsCheck","DhcpCheck"})
            if (((System.Windows.Controls.CheckBox)window.FindName(id)).IsChecked != true) throw new Exception(id);
    }
}
