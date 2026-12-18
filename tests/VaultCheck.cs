using System;
using System.IO;
using System.Reflection;
using System.Windows;
class Check {
    [STAThread]
    static void Main() {
        var asm = Assembly.LoadFrom(Path.GetFullPath("publish/NetGuard.dll"));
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
        var window = (Window)Activator.CreateInstance(asm.GetType("NetGuard.MainWindow",true));
        foreach (var id in new[]{"RdpCheck","PrintingCheck","DnsCheck","DhcpCheck"})
            if (((System.Windows.Controls.CheckBox)window.FindName(id)).IsChecked != true) throw new Exception(id);
    }
}
