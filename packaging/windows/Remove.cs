using System;
using System.IO;
using System.Windows.Forms;
using Microsoft.Win32;
class RemoveApp {
    [STAThread] static void Main(){
        string dir=AppDomain.CurrentDomain.BaseDirectory;
        if(MessageBox.Show("卸载 VerityGate？本地项目记录将保留在 "+dir+"var。","VerityGate",MessageBoxButtons.YesNo)!=DialogResult.Yes)return;
        try {
            string exe=Path.Combine(dir,"VerityGate.exe");
            using(File.Open(exe,FileMode.Open,FileAccess.ReadWrite,FileShare.None)){}
            foreach(string line in File.ReadAllLines(Path.Combine(dir,"inventory.txt"))){
                string file=Path.GetFullPath(Path.Combine(dir,line));
                if(file.StartsWith(dir,StringComparison.OrdinalIgnoreCase)&&File.Exists(file)&&!file.EndsWith("uninstall.exe",StringComparison.OrdinalIgnoreCase)) File.Delete(file);
            }
            File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"VerityGate.lnk"));
            Registry.CurrentUser.DeleteSubKeyTree(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\VerityGate",false);
            MessageBox.Show("已卸载。保留的数据位于 "+dir);
        }catch(Exception ex){MessageBox.Show("请先关闭 VerityGate。"+ex.Message);}
    }
}
