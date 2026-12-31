using System;
using System.IO;
using System.IO.Compression;
using System.Windows.Forms;
using System.Diagnostics;
using System.Reflection;
using Microsoft.Win32;
[assembly: System.Reflection.AssemblyFileVersion("1.1.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("1.1.0")]
class Setup {
    // A previous uninstall can leave local data, including files beside var.
    static void InstallFiles(string stage, string target) {
        if(!Directory.Exists(target)) {
            Directory.Move(stage,target);
            return;
        }
        if(File.Exists(Path.Combine(target,"VerityGate.exe")) || File.Exists(Path.Combine(target,"inventory.txt")))
            throw new IOException("请先卸载已安装的 验真关（VerityGate）。需要保留数据时，请在清理提示中选择否。");
        var moved = new System.Collections.Generic.List<string>();
        string old = Path.Combine(target,"uninstall.exe");
        string backup = stage + ".old";
        try {
            if(File.Exists(old)) File.Move(old,backup);
            foreach(string path in Directory.GetFiles(stage,"*",SearchOption.AllDirectories)) {
                string relative=path.Substring(stage.Length+1);
                string destination=Path.Combine(target,relative);
                string parent=target;
                foreach(string part in relative.Split(Path.DirectorySeparatorChar)) {
                    parent=Path.Combine(parent,part);
                    if(parent==destination) break;
                    if(!Directory.Exists(parent)) Directory.CreateDirectory(parent);
                    RemoveApp.CheckDirectory(parent);
                }
                File.Move(path,destination);
                moved.Add(destination);
            }
        } catch {
            foreach(string path in moved) {
                File.Move(path,Path.Combine(stage,path.Substring(target.Length+1)));
            }
            if(File.Exists(backup)) File.Move(backup,old);
            throw;
        }
        Directory.Delete(stage,true);
        if(File.Exists(backup)) File.Delete(backup);
    }
    [STAThread] static void Main(string[] args) {
        Application.EnableVisualStyles();
        bool test=args.Length==1 && args[0]=="--test";
        string parent=test?AppDomain.CurrentDomain.BaseDirectory:Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string root=Path.Combine(parent,"VerityGate");
        string target=Path.Combine(root,"app");
        string stage=Path.Combine(root,Guid.NewGuid().ToString("N"));
        if(!test && MessageBox.Show("安装 验真关（VerityGate） 到 "+target+" 并创建桌面快捷方式？","验真关（VerityGate） | Windows x64",MessageBoxButtons.OKCancel)!=DialogResult.OK)return;
        Form form=new Form{Text="验真关（VerityGate）",Width=390,Height=100,StartPosition=FormStartPosition.CenterScreen,ControlBox=false};
        ProgressBar bar=new ProgressBar{Dock=DockStyle.Fill};
        form.Controls.Add(bar);
        if(!test)form.Show();
        try {
            Directory.CreateDirectory(root);
            RemoveApp.CheckDirectory(root);
            if(Directory.Exists(target)) RemoveApp.CheckDirectory(target);
            Directory.CreateDirectory(stage);
            using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("payload"))
            using(var zip=new ZipArchive(data,ZipArchiveMode.Read)){
                bar.Maximum=zip.Entries.Count;
                foreach(var item in zip.Entries){
                    string path=Path.GetFullPath(Path.Combine(stage,item.FullName));
                    if(!path.StartsWith(stage+"\\",StringComparison.OrdinalIgnoreCase))throw new IOException();
                    Directory.CreateDirectory(Path.GetDirectoryName(path));
                    if(item.Name!="")item.ExtractToFile(path);
                    if(++bar.Value%30==0)Application.DoEvents();
                }
            }
            InstallFiles(stage,target);
            string exe=Path.Combine(target,"VerityGate.exe");
            if(test)return;
            Type shell=Type.GetTypeFromProgID("WScript.Shell");
            dynamic instance=Activator.CreateInstance(shell);
            dynamic shortcut=instance.CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"VerityGate.lnk"));
            shortcut.TargetPath=exe;
            shortcut.WorkingDirectory=target;
            shortcut.Save();
            using(var reg=Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\VerityGate")){
                reg.SetValue("DisplayName","验真关（VerityGate） (x64)");
                reg.SetValue("DisplayVersion","1.1.0");
                reg.SetValue("UninstallString","\""+Path.Combine(target,"uninstall.exe")+"\"");
            }
            form.Hide();
            Process.Start(exe);
        } catch(Exception ex){
            Environment.ExitCode=1;
            if(Directory.Exists(stage) && !File.Exists(stage+".old")) {
                try { Directory.Delete(stage,true); } catch(IOException) {}
            }
            if(test)Console.Error.WriteLine(ex);else MessageBox.Show(ex.Message,"验真关（VerityGate）");
        }
    }
}
