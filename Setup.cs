// KvmLite.exe --msi-setup install <userSID> task|notask   /   --msi-setup uninstall
// Called by the MSI (as SYSTEM, after files are copied / before they are removed). Does what install-admin.cmd does.
using System;
using System.Diagnostics;
using System.Linq;
using System.Security.Principal;
using Microsoft.Win32;

namespace KvmLite
{
    static class MsiSetup
    {
        static int Exec(string file, string args)
        {
            try
            {
                var p = Process.Start(new ProcessStartInfo(file, args) { UseShellExecute = false, CreateNoWindow = true });
                p.WaitForExit(30000);
                return p.HasExited ? p.ExitCode : -1;
            }
            catch { return -1; }
        }

        public static int Run(string[] a)
        {
            string exe = Process.GetCurrentProcess().MainModule.FileName;
            if (a.Length >= 2 && a[1] == "uninstall")
            {
                Exec("schtasks", "/end /tn KvmLite");
                Exec("schtasks", "/delete /tn KvmLite /f");
                int me = Process.GetCurrentProcess().Id;
                foreach (var p in Process.GetProcessesByName("KvmLite").Where(p => p.Id != me))   // only the installed copy, never a portable one
                    try { if (string.Equals(p.MainModule.FileName, exe, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(3000); } } catch { }
                Exec("netsh", "advfirewall firewall delete rule name=KvmLite program=\"" + exe + "\"");   // only ours: Windows names its own prompt rules for the portable copy "kvmlite" too
                return 0;
            }
            if (a.Length < 4 || a[1] != "install") return 2;

            Exec("netsh", "advfirewall firewall delete rule name=KvmLite program=\"" + exe + "\"");   // only ours: Windows names its own prompt rules for the portable copy "kvmlite" too
            if (Exec("netsh", "advfirewall firewall add rule name=KvmLite dir=in action=allow program=\"" + exe + "\" enable=yes profile=private,domain") != 0) return 3;

            if (a[3] != "task") return 0;
            string user;
            try { user = new SecurityIdentifier(a[2]).Translate(typeof(NTAccount)).Value; }
            catch { return 4; }
            Exec("schtasks", "/end /tn KvmLite");
            if (Exec("schtasks", "/create /tn KvmLite /tr \"\\\"" + exe + "\\\" --tray\" /sc onlogon /ru \"" + user + "\" /it /rl highest /f") != 0) return 5;
            // the task replaces the per-user "start with Windows" entry, so it doesn't start twice
            try { using (var k = Registry.Users.OpenSubKey(a[2] + @"\Software\Microsoft\Windows\CurrentVersion\Run", true)) if (k != null) k.DeleteValue("KvmLite", false); } catch { }
            Exec("schtasks", "/run /tn KvmLite");
            return 0;
        }
    }
}
