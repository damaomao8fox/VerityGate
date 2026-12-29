using System;
using System.IO;
using System.IO.Compression;
using System.Windows.Forms;
using System.Diagnostics;
using System.Reflection;
using Microsoft.Win32;
class Setup {
    [STAThread] static void Main(string[] args) {
        Application.EnableVisualStyles();
        bool test=args.Length==1 && args[0]=="--test";
        string parent=test?AppDomain.CurrentDomain.BaseDirectory:Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string root=Path.Combine(parent,"VerityGate");
        string target=Path.Combine(root,"app");
        string stage=Path.Combine(root,Guid.NewGuid().ToString("N"));
        if(!test && MessageBox.Show("安装 VerityGate 到 "+target+" 并创建桌面快捷方式？","VerityGate | Windows x64",MessageBoxButtons.OKCancel)!=DialogResult.OK)return;
        Form form=new Form{Text="VerityGate",Width=390,Height=100,StartPosition=FormStartPosition.CenterScreen,ControlBox=false};
        ProgressBar bar=new ProgressBar{Dock=DockStyle.Fill};
        form.Controls.Add(bar);
        if(!test)form.Show();
        try {
            if(Directory.Exists(target))throw new Exception("安装目录已存在，请先卸载旧版。");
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
            Directory.Move(stage,target);
            string exe=Path.Combine(target,"VerityGate.exe");
            if(test)return;
            Type shell=Type.GetTypeFromProgID("WScript.Shell");
            dynamic instance=Activator.CreateInstance(shell);
            dynamic shortcut=instance.CreateShortcut(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"VerityGate.lnk"));
            shortcut.TargetPath=exe;
            shortcut.WorkingDirectory=target;
            shortcut.Save();
            using(var reg=Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\VerityGate")){
                reg.SetValue("DisplayName","VerityGate (x64)");
                reg.SetValue("DisplayVersion","1.0.0");
                reg.SetValue("UninstallString","\""+Path.Combine(target,"uninstall.exe")+"\"");
            }
            form.Hide();
            Process.Start(exe);
        } catch(Exception ex){Environment.ExitCode=1;if(test)Console.Error.WriteLine(ex);else MessageBox.Show(ex.Message,"VerityGate");}
    }
}
