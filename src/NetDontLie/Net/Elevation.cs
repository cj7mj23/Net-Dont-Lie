using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;

namespace NetDontLie.Net
{
    /// <summary>Un comando del sistema (solo netsh o ipconfig) que puede necesitar elevación.</summary>
    public sealed class SysCommand
    {
        public string Exe { get; }
        public string Args { get; }
        public SysCommand(string exe, string args) { Exe = exe; Args = args; }
        public override string ToString() => Exe + " " + Args;
    }

    public sealed class CommandResult
    {
        public bool Success;
        public bool Cancelled;
        public string Output = "";
    }

    /// <summary>
    /// Ejecuta comandos de red con privilegios. Si la app ya es administrador los ejecuta directamente;
    /// si no, se relanza a sí misma con el verbo "runas" (aviso UAC) solo para esos comandos.
    /// Solo se permiten netsh.exe e ipconfig.exe de System32.
    /// </summary>
    public static class Elevation
    {
        public const string ElevatedVerb = "--ndl-elevated";
        private static readonly string[] Allowed = { "netsh", "ipconfig" };

        public static bool IsAdmin
        {
            get
            {
                try
                {
                    using (var id = WindowsIdentity.GetCurrent())
                        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
                catch { return false; }
            }
        }

        public static Task<CommandResult> RunAsync(IList<SysCommand> commands)
        {
            return Task.Run(() =>
            {
                if (IsAdmin) return RunLocal(commands);
                return RunViaUac(commands);
            });
        }

        /// <summary>Reinicia la aplicación completa como administrador.</summary>
        public static bool RestartAsAdmin()
        {
            try
            {
                Process.Start(new ProcessStartInfo(ExePath) { UseShellExecute = true, Verb = "runas" });
                return true;
            }
            catch (Win32Exception) { return false; }
        }

        private static string ExePath => Process.GetCurrentProcess().MainModule.FileName;

        private static CommandResult RunViaUac(IList<SysCommand> commands)
        {
            var payload = string.Join("\n", commands.Select(c => c.Exe + "\t" + c.Args));
            var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(payload));
            var outFile = Path.Combine(Path.GetTempPath(), "ndl-" + Guid.NewGuid().ToString("N") + ".txt");
            var res = new CommandResult();
            try
            {
                var psi = new ProcessStartInfo(ExePath, ElevatedVerb + " " + b64 + " \"" + outFile + "\"")
                {
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
                using (var p = Process.Start(psi))
                {
                    p.WaitForExit();
                    res.Success = p.ExitCode == 0;
                }
                res.Output = File.Exists(outFile) ? File.ReadAllText(outFile, Encoding.UTF8) : "(sin salida)";
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                res.Cancelled = true;
                res.Output = "Elevación cancelada por el usuario.";
            }
            catch (Exception ex)
            {
                res.Output = "No se pudo ejecutar con privilegios: " + ex.Message;
            }
            finally
            {
                try { if (File.Exists(outFile)) File.Delete(outFile); } catch { }
            }
            return res;
        }

        /// <summary>Punto de entrada de la instancia elevada.</summary>
        public static int RunElevatedFromArgs(string[] args)
        {
            if (args.Length < 3) return 2;
            CommandResult res;
            try
            {
                var payload = Encoding.UTF8.GetString(Convert.FromBase64String(args[1]));
                var cmds = payload.Split('\n').Where(l => l.Length > 0).Select(l =>
                {
                    var i = l.IndexOf('\t');
                    return new SysCommand(l.Substring(0, i), l.Substring(i + 1));
                }).ToList();
                res = RunLocal(cmds);
            }
            catch (Exception ex)
            {
                res = new CommandResult { Output = "Error: " + ex.Message };
            }
            try { File.WriteAllText(args[2], res.Output, Encoding.UTF8); } catch { }
            return res.Success ? 0 : 1;
        }

        public static CommandResult RunLocal(IList<SysCommand> commands)
        {
            var res = new CommandResult { Success = true };
            var sb = new StringBuilder();
            Encoding oem;
            try { oem = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage); }
            catch { oem = Encoding.Default; }

            foreach (var c in commands)
            {
                if (!Allowed.Contains(c.Exe, StringComparer.OrdinalIgnoreCase))
                {
                    sb.AppendLine("Comando no permitido: " + c.Exe);
                    res.Success = false;
                    continue;
                }
                var exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), c.Exe + ".exe");
                sb.AppendLine("> " + c.Exe + " " + c.Args);
                try
                {
                    var psi = new ProcessStartInfo(exe, c.Args)
                    {
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        StandardOutputEncoding = oem,
                        StandardErrorEncoding = oem
                    };
                    using (var p = Process.Start(psi))
                    {
                        var errTask = p.StandardError.ReadToEndAsync();
                        var output = p.StandardOutput.ReadToEnd();
                        p.WaitForExit();
                        var text = (output + errTask.Result).Trim();
                        sb.AppendLine(text.Length == 0 ? "Correcto." : text);
                        if (p.ExitCode != 0)
                        {
                            res.Success = false;
                            sb.AppendLine("(código de salida " + p.ExitCode + ")");
                        }
                    }
                }
                catch (Exception ex)
                {
                    res.Success = false;
                    sb.AppendLine("Error: " + ex.Message);
                }
                sb.AppendLine();
            }
            res.Output = sb.ToString().Trim();
            return res;
        }
    }
}
