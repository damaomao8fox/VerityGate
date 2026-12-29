using System;
using System.IO;

class RemoveTests {
    static void Main() {
        foreach (string answers in new[]{"N","YN","YY"}) {
            string root = Path.Combine(Path.GetTempPath(),"VerityGateTest-"+Guid.NewGuid().ToString("N"));
            string app = Path.Combine(root,"app");
            string data = Path.Combine(app,"var","history.db");
            string exe = Path.Combine(app,"VerityGate.exe");
            Directory.CreateDirectory(Path.GetDirectoryName(data));
            File.WriteAllText(data,"records");
            File.WriteAllText(exe,"program");
            File.WriteAllText(Path.Combine(app,"uninstall.exe"),"program");
            File.WriteAllText(Path.Combine(app,"inventory.txt"),"VerityGate.exe\nuninstall.exe\n../outside");
            File.WriteAllText(Path.Combine(root,"outside"),"untouched");
            int count=0;
            RemoveApp.Confirm(q=>answers[count++]=='Y', clean=>RemoveApp.Cleanup(app,clean));
            if(count!=answers.Length || File.Exists(exe)!=(answers=="N") ||
                File.Exists(data)!=(answers!="YY") || Directory.Exists(app)!=(answers!="YY") ||
                !File.Exists(Path.Combine(root,"outside"))) throw new Exception(answers);
            Console.WriteLine(answers+" PASS");
            Directory.Delete(root,true);
        }
    }
}
