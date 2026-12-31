using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

class RemoveApp {
    const string Key = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\VerityGate";

    internal static bool Confirm(Func<string, bool> ask, Action<bool> remove) {
        if (!ask("确定要卸载 验真关（VerityGate） 吗？")) return false;
        bool clean = ask("是否同时清理 验真关（VerityGate） 的本地数据？\n\n是：永久删除安装目录内的项目快照、验收记录、截图、配置及日志，无法恢复。\n否：仅卸载程序，保留这些数据以便重装后使用。\n\n安装目录：" + AppPath());
        remove(clean);
        return true;
    }

    static string AppPath() {
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VerityGate", "app");
    }

    internal static void CheckDirectory(string dir) {
        if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("发现目录链接，已停止操作：" + dir);
    }

    static void RemoveFiles(string dir, string root, bool clean, System.Collections.Generic.HashSet<string> files) {
        CheckDirectory(dir);
        foreach (string path in Directory.GetFileSystemEntries(dir)) {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0) {
                if (!clean) continue;
                if ((attrs & FileAttributes.Directory) != 0) Directory.Delete(path);
                else File.Delete(path);
            } else if ((attrs & FileAttributes.Directory) != 0) {
                if (!clean && String.Equals(path, Path.Combine(root,"var"), StringComparison.OrdinalIgnoreCase)) continue;
                RemoveFiles(path, root, clean, files);
            } else if (clean || files.Contains(path)) {
                if ((attrs & FileAttributes.ReadOnly) != 0) File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
                File.Delete(path);
            }
        }
        if (Directory.GetFileSystemEntries(dir).Length == 0) Directory.Delete(dir);
    }

    internal static void Cleanup(string dir, bool clean) {
        CheckDirectory(Path.GetDirectoryName(dir));
        CheckDirectory(dir);
        string inventory = Path.Combine(dir, "inventory.txt");
        var files = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!clean) {
            if ((File.GetAttributes(inventory) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("安装清单异常。");
            foreach (string file in File.ReadAllLines(inventory))
                files.Add(Path.GetFullPath(Path.Combine(dir,file)));
            files.Add(inventory);
        }
        RemoveFiles(dir, dir, clean, files);
    }

    [STAThread] static int Main() {
        Application.EnableVisualStyles();
        string app = AppPath();
        string root = Path.GetDirectoryName(app);
        try {
            Confirm(question => MessageBox.Show(question, "卸载 验真关（VerityGate）", MessageBoxButtons.YesNo,
                MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes, clean => {
                using (var guard = new Mutex(false, @"Local\VerityGateDesktop")) {
                    try {
                        if (!guard.WaitOne(0)) throw new IOException("请先关闭 验真关（VerityGate），再重新卸载。");
                    } catch (AbandonedMutexException) { }
                    CheckDirectory(root);
                    CheckDirectory(app);
                    string exe = Path.Combine(app,"VerityGate.exe");
                    string uninstall = Path.Combine(app,"uninstall.exe");
                    if (!String.Equals(Registry.GetValue(@"HKEY_CURRENT_USER\"+Key,"UninstallString",null) as string,
                            "\""+uninstall+"\"", StringComparison.OrdinalIgnoreCase))
                        throw new IOException("无法确认 验真关（VerityGate） 的安装位置，已停止卸载。");
                    if (File.Exists(exe))
                        using (File.Open(exe,FileMode.Open,FileAccess.Read,FileShare.None)) {}
                    Cleanup(app, clean);
                    if (Directory.GetFileSystemEntries(root).Length == 0) Directory.Delete(root);
                    File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"VerityGate.lnk"));
                    Registry.CurrentUser.DeleteSubKeyTree(Key,false);
                    MessageBox.Show(Directory.Exists(app) ? "已卸载，保留的数据位于：" + app : "验真关（VerityGate） 已卸载，安装目录已清理。","验真关（VerityGate）");
                }
            });
            return 0;
        } catch(Exception ex) {
            MessageBox.Show("卸载未完成。\n" + ex.Message,"验真关（VerityGate）",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}
