using System;
using System.IO;
using System.Windows.Forms;
using System.Diagnostics;
using System.Drawing;
using System.Threading;
[assembly: System.Reflection.AssemblyFileVersion("1.1.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("1.1.0")]
class App : Form {
    Process server;
    string root = AppDomain.CurrentDomain.BaseDirectory;
    Label status = new Label {Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleCenter,Text="正在启动 验真关（VerityGate）…"};
    [STAThread] static void Main(string[] args) {
        using(var guard=new Mutex(false,"Local\\VerityGateDesktop")) {
            if(!guard.WaitOne(0)){MessageBox.Show("验真关（VerityGate） 已运行，请查看启动窗口。");return;}
            Application.EnableVisualStyles();
            Application.Run(new App(args.Length>0 && args[0]=="--test"));
        }
    }
    App(bool test) {
        Text="验真关（VerityGate）";
        ClientSize=new Size(380,112);
        StartPosition=FormStartPosition.CenterScreen;
        Controls.Add(status);
        Button open=new Button{Text="打开工作台",Dock=DockStyle.Bottom,Height=38,Enabled=false};
        Controls.Add(open);
        var info=new ProcessStartInfo(Path.Combine(root,"python.exe")," -B start.py"+(test?" --test":"")){
            UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=root,RedirectStandardInput=true};
        server=Process.Start(info);
        TimerCheck(open,test);
        FormClosing+=delegate {
            if(!server.HasExited){
                server.StandardInput.Close();
                if(!server.WaitForExit(6000))server.Kill();
            }
        };
    }
    void TimerCheck(Button open,bool test){
        var timer=new System.Windows.Forms.Timer{Interval=400};
        timer.Tick+=delegate {
            if(server.HasExited){
                timer.Stop();
                MessageBox.Show("启动失败，请查看 "+Path.Combine(root,"startup.log"));
                Close();
                return;
            }
            try {
                using(var stream=new FileStream(Path.Combine(root,"startup.log"),FileMode.Open,FileAccess.Read,FileShare.ReadWrite))
                using(var reader=new StreamReader(stream)){
                    if(!reader.ReadToEnd().Contains("Application startup complete"))return;
                }
                string url=File.ReadAllText(Path.Combine(root,"address.txt"));
                var uri=new Uri(url);
                if(uri.Host!="127.0.0.1" || uri.Scheme!="http")return;
                timer.Stop();
                status.Text="工作台运行中   "+url+"\n关闭此窗口即可停止服务";
                open.Enabled=true;
                open.Click+=delegate {Process.Start(url);};
                if(test)Close();
            } catch(IOException){}
        };
        timer.Start();
    }
}
