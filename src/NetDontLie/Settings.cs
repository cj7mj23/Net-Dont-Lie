using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using NetDontLie.Net;

namespace NetDontLie
{
    /// <summary>
    /// Configuración en un .ini sencillo. Portable: junto al .exe si la carpeta es escribible;
    /// si no (p. ej. Archivos de programa), en %APPDATA%\NetDontLie. Solo se escribe al guardar.
    /// </summary>
    public sealed class Settings
    {
        /// <summary>Destinos del panel de latencias: "Nombre=host". {gateway} y {dns} se resuelven solos.</summary>
        public List<KeyValuePair<string, string>> LatencyTargets = new List<KeyValuePair<string, string>>
        {
            new KeyValuePair<string, string>("Puerta de enlace", "{gateway}"),
            new KeyValuePair<string, string>("DNS", "{dns}"),
            new KeyValuePair<string, string>("Cloudflare", "1.1.1.1"),
            new KeyValuePair<string, string>("Google", "8.8.8.8"),
        };

        public bool PublicIpEnabled = true;
        public string PublicIpServices = PublicIp.DefaultServices;
        public int PublicIpRefreshMinutes = 5;
        public string ThemePreset = "Claro";
        public Dictionary<string, string> ThemeColors = new Dictionary<string, string>();

        public static Settings Current { get; private set; } = Load();

        private static string PortablePath =>
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "NetDontLie.ini");

        private static string AppDataPath =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "NetDontLie", "NetDontLie.ini");

        /// <summary>Ruta de un fichero de datos de NDL (sesiones, huellas SSH…) en la misma carpeta que los ajustes.</summary>
        public static string DataFile(string name)
        {
            string dir;
            if (FilePath != null) dir = Path.GetDirectoryName(FilePath);
            else if (Writable(AppDomain.CurrentDomain.BaseDirectory)) dir = AppDomain.CurrentDomain.BaseDirectory;
            else dir = Path.GetDirectoryName(AppDataPath);
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, name);
        }

        private static bool Writable(string dir)
        {
            try
            {
                var t = Path.Combine(dir, ".ndl-" + Guid.NewGuid().ToString("N"));
                File.WriteAllText(t, "");
                File.Delete(t);
                return true;
            }
            catch { return false; }
        }

        public static string FilePath => File.Exists(PortablePath) ? PortablePath : File.Exists(AppDataPath) ? AppDataPath : null;

        private static Settings Load()
        {
            var s = new Settings();
            try
            {
                var path = FilePath;
                if (path == null) return s;
                var targets = new List<KeyValuePair<string, string>>();
                foreach (var raw in File.ReadAllLines(path, Encoding.UTF8))
                {
                    var line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("#")) continue;
                    var i = line.IndexOf('=');
                    if (i <= 0) continue;
                    var k = line.Substring(0, i).Trim();
                    var v = line.Substring(i + 1).Trim();
                    if (k == "target")
                    {
                        var j = v.IndexOf('|');
                        if (j > 0) targets.Add(new KeyValuePair<string, string>(v.Substring(0, j), v.Substring(j + 1)));
                    }
                    else if (k == "publicip.enabled") s.PublicIpEnabled = v != "0";
                    else if (k == "publicip.services" && v.Length > 0) s.PublicIpServices = v;
                    else if (k == "publicip.refresh" && int.TryParse(v, out var m) && m > 0) s.PublicIpRefreshMinutes = m;
                    else if (k == "theme.preset" && v.Length > 0) s.ThemePreset = v;
                    else if (k.StartsWith("theme.color.")) s.ThemeColors[k.Substring(12)] = v;
                }
                if (targets.Count > 0) s.LatencyTargets = targets;
            }
            catch { }
            return s;
        }

        public string Save()
        {
            var sb = new StringBuilder();
            sb.AppendLine("; Configuración de Net Don't Lie");
            foreach (var t in LatencyTargets) sb.AppendLine("target=" + t.Key + "|" + t.Value);
            sb.AppendLine("publicip.enabled=" + (PublicIpEnabled ? "1" : "0"));
            sb.AppendLine("publicip.services=" + PublicIpServices);
            sb.AppendLine("publicip.refresh=" + PublicIpRefreshMinutes);
            sb.AppendLine("theme.preset=" + ThemePreset);
            foreach (var kv in ThemeColors) sb.AppendLine("theme.color." + kv.Key + "=" + kv.Value);
            foreach (var path in new[] { FilePath, PortablePath, AppDataPath }.Where(p => p != null))
            {
                try
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(path));
                    File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
                    return path;
                }
                catch { }
            }
            return null;
        }
    }
}
