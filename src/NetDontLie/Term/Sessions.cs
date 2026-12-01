using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Ports;
using System.Linq;
using System.Management;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace NetDontLie.Term
{
    public enum Proto { SSH, Telnet, Serial }

    /// <summary>Conexión guardada (como una sesión de PuTTY).</summary>
    public sealed class Profile
    {
        public string Name = "";
        public Proto Protocol = Proto.SSH;
        public string Host = "";
        public int Port = 22;
        public string User = "";
        public string KeyFile = "";
        public string PasswordProtected = ""; // cifrada con DPAPI (solo la descifra este usuario de Windows)
        public string ComPort = "COM1";
        public int Baud = 9600;
        public int DataBits = 8;
        public Parity Parity = Parity.None;
        public StopBits StopBits = StopBits.One;
        public Handshake Flow = Handshake.None;
        public bool LocalEcho;
        public string Enter = "CR"; // CR, LF, CRLF

        public Profile Clone() => (Profile)MemberwiseClone();

        public string Describe()
        {
            switch (Protocol)
            {
                case Proto.Serial: return $"{ComPort} {Baud} {DataBits}{Parity.ToString()[0]}{(StopBits == StopBits.One ? "1" : StopBits == StopBits.Two ? "2" : "1.5")}";
                case Proto.Telnet: return $"telnet {Host}:{Port}";
                default: return $"ssh {(User.Length > 0 ? User + "@" : "")}{Host}{(Port != 22 ? ":" + Port : "")}";
            }
        }

        public byte[] EnterBytes => Enter == "LF" ? new byte[] { 10 } : Enter == "CRLF" ? new byte[] { 13, 10 } : new byte[] { 13 };

        public string Password
        {
            get
            {
                if (string.IsNullOrEmpty(PasswordProtected)) return null;
                try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(PasswordProtected), null, DataProtectionScope.CurrentUser)); }
                catch { return null; }
            }
            set
            {
                PasswordProtected = string.IsNullOrEmpty(value) ? "" :
                    Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser));
            }
        }
    }

    /// <summary>Guarda las sesiones en NetDontLie.sessions (junto a los ajustes).</summary>
    public static class ProfileStore
    {
        private static string FilePath => Settings.DataFile("NetDontLie.sessions");

        public static List<Profile> Load()
        {
            var list = new List<Profile>();
            try
            {
                if (!File.Exists(FilePath)) return list;
                Profile cur = null;
                foreach (var raw in File.ReadAllLines(FilePath, Encoding.UTF8))
                {
                    var line = raw.Trim();
                    if (line.StartsWith("[") && line.EndsWith("]")) { cur = new Profile { Name = line.Substring(1, line.Length - 2) }; list.Add(cur); continue; }
                    var i = line.IndexOf('=');
                    if (cur == null || i <= 0) continue;
                    var k = line.Substring(0, i); var v = line.Substring(i + 1);
                    int.TryParse(v, out var n);
                    switch (k)
                    {
                        case "protocol": Enum.TryParse(v, out cur.Protocol); break;
                        case "host": cur.Host = v; break;
                        case "port": cur.Port = n; break;
                        case "user": cur.User = v; break;
                        case "key": cur.KeyFile = v; break;
                        case "password": cur.PasswordProtected = v; break;
                        case "com": cur.ComPort = v; break;
                        case "baud": cur.Baud = n; break;
                        case "databits": cur.DataBits = n; break;
                        case "parity": Enum.TryParse(v, out cur.Parity); break;
                        case "stopbits": Enum.TryParse(v, out cur.StopBits); break;
                        case "flow": Enum.TryParse(v, out cur.Flow); break;
                        case "echo": cur.LocalEcho = v == "1"; break;
                        case "enter": cur.Enter = v; break;
                    }
                }
            }
            catch { }
            return list.OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        }

        public static void Save(IEnumerable<Profile> profiles)
        {
            var sb = new StringBuilder();
            foreach (var p in profiles)
            {
                sb.AppendLine("[" + p.Name.Replace("[", "(").Replace("]", ")") + "]");
                sb.AppendLine("protocol=" + p.Protocol);
                sb.AppendLine("host=" + p.Host);
                sb.AppendLine("port=" + p.Port);
                sb.AppendLine("user=" + p.User);
                sb.AppendLine("key=" + p.KeyFile);
                sb.AppendLine("password=" + p.PasswordProtected);
                sb.AppendLine("com=" + p.ComPort);
                sb.AppendLine("baud=" + p.Baud);
                sb.AppendLine("databits=" + p.DataBits);
                sb.AppendLine("parity=" + p.Parity);
                sb.AppendLine("stopbits=" + p.StopBits);
                sb.AppendLine("flow=" + p.Flow);
                sb.AppendLine("echo=" + (p.LocalEcho ? "1" : "0"));
                sb.AppendLine("enter=" + p.Enter);
                sb.AppendLine();
            }
            File.WriteAllText(FilePath, sb.ToString(), Encoding.UTF8);
        }

        /// <summary>Importa las sesiones SSH/Telnet/serie guardadas en PuTTY (HKCU\Software\SimonTatham\PuTTY\Sessions).</summary>
        public static List<Profile> ImportPutty()
        {
            var list = new List<Profile>();
            using (var root = Registry.CurrentUser.OpenSubKey(@"Software\SimonTatham\PuTTY\Sessions"))
            {
                if (root == null) return list;
                foreach (var name in root.GetSubKeyNames())
                {
                    using (var k = root.OpenSubKey(name))
                    {
                        if (k == null) continue;
                        var proto = (k.GetValue("Protocol") as string ?? "ssh").ToLowerInvariant();
                        var p = new Profile { Name = Uri.UnescapeDataString(name) + " (PuTTY)" };
                        if (proto == "serial")
                        {
                            p.Protocol = Proto.Serial;
                            p.ComPort = k.GetValue("SerialLine") as string ?? "COM1";
                            p.Baud = k.GetValue("SerialSpeed") is int sp ? sp : 9600;
                        }
                        else if (proto == "ssh" || proto == "telnet")
                        {
                            p.Protocol = proto == "ssh" ? Proto.SSH : Proto.Telnet;
                            p.Host = k.GetValue("HostName") as string ?? "";
                            p.Port = k.GetValue("PortNumber") is int port ? port : (proto == "ssh" ? 22 : 23);
                            p.User = k.GetValue("UserName") as string ?? "";
                            p.KeyFile = k.GetValue("PublicKeyFile") as string ?? "";
                            if (p.Host.Length == 0) continue;
                        }
                        else continue;
                        list.Add(p);
                    }
                }
            }
            return list;
        }
    }

    /// <summary>Huellas de los servidores SSH ya aceptados (NetDontLie.knownhosts).</summary>
    public static class KnownHosts
    {
        private static string FilePath => Settings.DataFile("NetDontLie.knownhosts");

        public static string Get(string host, int port, string keyType)
        {
            try
            {
                if (!File.Exists(FilePath)) return null;
                var key = host.ToLowerInvariant() + ":" + port + " " + keyType + " ";
                foreach (var l in File.ReadAllLines(FilePath))
                    if (l.StartsWith(key)) return l.Substring(key.Length).Trim();
            }
            catch { }
            return null;
        }

        public static void Set(string host, int port, string keyType, string fingerprint)
        {
            var key = host.ToLowerInvariant() + ":" + port + " " + keyType + " ";
            var lines = File.Exists(FilePath) ? File.ReadAllLines(FilePath).Where(l => !l.StartsWith(key)).ToList() : new List<string>();
            lines.Add(key + fingerprint);
            File.WriteAllLines(FilePath, lines);
        }
    }

    /// <summary>Puertos serie del equipo con su nombre descriptivo (p. ej. «USB-SERIAL CH340 (COM5)»).</summary>
    public static class ComPorts
    {
        public static string[] Names()
        {
            try { return SerialPort.GetPortNames().Distinct().OrderBy(n => n.Length).ThenBy(n => n).ToArray(); }
            catch { return new string[0]; }
        }

        /// <summary>Nombre del puerto → descripción (consulta WMI; tarda unos cientos de ms).</summary>
        public static Dictionary<string, string> Descriptions()
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (var s = new ManagementObjectSearcher("SELECT Name, Manufacturer FROM Win32_PnPEntity WHERE Name LIKE '%(COM%'"))
                    foreach (ManagementObject o in s.Get())
                    {
                        var name = o["Name"] as string ?? "";
                        var a = name.LastIndexOf("(COM", StringComparison.OrdinalIgnoreCase);
                        if (a < 0) continue;
                        var b = name.IndexOf(')', a);
                        if (b < 0) continue;
                        var port = name.Substring(a + 1, b - a - 1);
                        var desc = name.Substring(0, a).Trim();
                        var man = o["Manufacturer"] as string;
                        if (!string.IsNullOrEmpty(man) && !man.StartsWith("(") && desc.IndexOf(man, StringComparison.OrdinalIgnoreCase) < 0) desc += " · " + man;
                        d[port] = desc;
                    }
            }
            catch { }
            return d;
        }
    }

    // =================================================================================== sesiones activas

    public interface ITermSession : IDisposable
    {
        event Action<byte[]> Data;
        event Action<string> Closed;   // motivo
        /// <summary>Conecta (bloqueante; se llama desde un hilo de fondo). Lanza excepción con mensaje claro si falla.</summary>
        void Connect();
        void Send(byte[] data);
        void Resize(int cols, int rows);
        void SendBreak();
        bool Connected { get; }
    }

    /// <summary>Preguntas que la sesión necesita hacer al usuario (se responden en el hilo de la interfaz).</summary>
    public interface IPrompter
    {
        bool ConfirmHostKey(string host, int port, string keyType, string fingerprint, string previous);
        string AskSecret(string title, string prompt);
    }

    public sealed class SshSession : ITermSession
    {
        public event Action<byte[]> Data;
        public event Action<string> Closed;
        private readonly Profile _p;
        private readonly IPrompter _ask;
        private SshClient _client;
        private ShellStream _shell;
        private int _cols, _rows;
        private volatile bool _closing;
        private bool _hostKeyRejected;
        public bool Connected => _client?.IsConnected == true && _shell != null;

        public SshSession(Profile p, IPrompter ask, int cols, int rows) { _p = p; _ask = ask; _cols = cols; _rows = rows; }

        public void Connect()
        {
            var user = _p.User;
            if (string.IsNullOrEmpty(user))
            {
                user = _ask.AskSecret("Usuario", "Usuario para " + _p.Host + ":");
                if (string.IsNullOrEmpty(user)) throw new OperationCanceledException("Conexión cancelada.");
            }
            var methods = new List<AuthenticationMethod>();
            if (!string.IsNullOrEmpty(_p.KeyFile))
            {
                if (!File.Exists(_p.KeyFile)) throw new Exception("No existe el fichero de clave: " + _p.KeyFile);
                PrivateKeyFile key;
                try { key = new PrivateKeyFile(_p.KeyFile); }
                catch (SshPassPhraseNullOrEmptyException)
                {
                    var pass = _ask.AskSecret("Frase de paso", "Frase de paso de la clave " + Path.GetFileName(_p.KeyFile) + ":");
                    if (pass == null) throw new OperationCanceledException("Conexión cancelada.");
                    key = new PrivateKeyFile(_p.KeyFile, pass);
                }
                methods.Add(new PrivateKeyAuthenticationMethod(user, key));
            }
            string password = _p.Password;
            string GetPassword()
            {
                if (password == null) password = _ask.AskSecret("Contraseña", "Contraseña de " + user + "@" + _p.Host + ":");
                return password;
            }
            if (methods.Count == 0 || _p.Password != null)
            {
                if (methods.Count == 0 && GetPassword() == null) throw new OperationCanceledException("Conexión cancelada.");
                methods.Add(new PasswordAuthenticationMethod(user, password ?? ""));
                var ki = new KeyboardInteractiveAuthenticationMethod(user);
                ki.AuthenticationPrompt += (s, e) =>
                {
                    foreach (var pr in e.Prompts)
                        pr.Response = pr.Request.IndexOf("password", StringComparison.OrdinalIgnoreCase) >= 0 || pr.Request.IndexOf("contrase", StringComparison.OrdinalIgnoreCase) >= 0
                            ? GetPassword() ?? ""
                            : _ask.AskSecret("Autenticación", pr.Request) ?? "";
                };
                methods.Add(ki);
            }
            var info = new ConnectionInfo(_p.Host, _p.Port, user, methods.ToArray()) { Timeout = TimeSpan.FromSeconds(15) };
            _client = new SshClient(info) { KeepAliveInterval = TimeSpan.FromSeconds(30) };
            _client.HostKeyReceived += (s, e) =>
            {
                var fp = "SHA256:" + e.FingerPrintSHA256;
                var prev = KnownHosts.Get(_p.Host, _p.Port, e.HostKeyName);
                if (prev == fp) { e.CanTrust = true; return; }
                e.CanTrust = _ask.ConfirmHostKey(_p.Host, _p.Port, e.HostKeyName, fp, prev);
                _hostKeyRejected = !e.CanTrust;
                if (e.CanTrust) KnownHosts.Set(_p.Host, _p.Port, e.HostKeyName, fp);
            };
            _client.ErrorOccurred += (s, e) => Close("Error: " + e.Exception.Message);
            try { _client.Connect(); }
            catch (SshConnectionException) when (_hostKeyRejected)
            { throw new Exception("Conexión cancelada: no se ha aceptado la huella del servidor."); }
            catch (SshAuthenticationException ex) { throw new Exception("Autenticación fallida: " + ex.Message); }
            catch (SocketException ex) { throw new Exception("No se pudo conectar a " + _p.Host + ":" + _p.Port + " — " + ex.Message); }
            catch (SshOperationTimeoutException) { throw new Exception("Tiempo de espera agotado conectando a " + _p.Host + ":" + _p.Port); }
            _shell = _client.CreateShellStream("xterm-256color", (uint)_cols, (uint)_rows, 0, 0, 65536);
            _shell.DataReceived += (s, e) => Data?.Invoke(e.Data);
            _shell.Closed += (s, e) => Close("Sesión cerrada por el servidor.");
        }

        public void Send(byte[] data)
        {
            if (_shell == null) return;
            try { _shell.Write(data, 0, data.Length); _shell.Flush(); }
            catch (Exception ex) { Close("Error al enviar: " + ex.Message); }
        }

        public void Resize(int cols, int rows)
        {
            _cols = cols; _rows = rows;
            try { _shell?.ChangeWindowSize((uint)cols, (uint)rows, 0, 0); } catch { }
        }

        public void SendBreak() { }

        private void Close(string why)
        {
            if (_closing) return;
            _closing = true;
            Closed?.Invoke(why);
        }

        public void Dispose()
        {
            _closing = true;
            try { _shell?.Dispose(); } catch { }
            try { if (_client?.IsConnected == true) _client.Disconnect(); } catch { }
            try { _client?.Dispose(); } catch { }
        }
    }

    public sealed class TelnetSession : ITermSession
    {
        public event Action<byte[]> Data;
        public event Action<string> Closed;
        private readonly Profile _p;
        private TcpClient _tcp;
        private NetworkStream _s;
        private Thread _reader;
        private int _cols, _rows;
        private bool _naws;
        private volatile bool _closing;
        public bool Connected => _tcp?.Connected == true;

        private const byte IAC = 255, DONT = 254, DO = 253, WONT = 252, WILL = 251, SB = 250, SE = 240;
        private const byte ECHO = 1, SGA = 3, TTYPE = 24, NAWS = 31;

        public TelnetSession(Profile p, int cols, int rows) { _p = p; _cols = cols; _rows = rows; }

        public void Connect()
        {
            _tcp = new TcpClient();
            var ar = _tcp.BeginConnect(_p.Host, _p.Port, null, null);
            if (!ar.AsyncWaitHandle.WaitOne(TimeSpan.FromSeconds(10)))
            {
                _tcp.Close();
                throw new Exception("Tiempo de espera agotado conectando a " + _p.Host + ":" + _p.Port);
            }
            try { _tcp.EndConnect(ar); }
            catch (SocketException ex) { throw new Exception("No se pudo conectar a " + _p.Host + ":" + _p.Port + " — " + ex.Message); }
            _tcp.NoDelay = true;
            _s = _tcp.GetStream();
            _reader = new Thread(ReadLoop) { IsBackground = true, Name = "telnet" };
            _reader.Start();
        }

        private void ReadLoop()
        {
            var buf = new byte[8192];
            var outBuf = new List<byte>(8192);
            int state = 0; byte verb = 0;
            var sub = new List<byte>();
            try
            {
                while (!_closing)
                {
                    var n = _s.Read(buf, 0, buf.Length);
                    if (n <= 0) break;
                    outBuf.Clear();
                    for (int i = 0; i < n; i++)
                    {
                        var b = buf[i];
                        switch (state)
                        {
                            case 0: if (b == IAC) state = 1; else outBuf.Add(b); break;
                            case 1:
                                if (b == IAC) { outBuf.Add(IAC); state = 0; }
                                else if (b == DO || b == DONT || b == WILL || b == WONT) { verb = b; state = 2; }
                                else if (b == SB) { sub.Clear(); state = 3; }
                                else state = 0;
                                break;
                            case 2: Negotiate(verb, b); state = 0; break;
                            case 3: if (b == IAC) state = 4; else sub.Add(b); break;
                            case 4:
                                if (b == SE) { SubNegotiation(sub); state = 0; }
                                else { sub.Add(b); state = 3; }
                                break;
                        }
                    }
                    if (outBuf.Count > 0) Data?.Invoke(outBuf.ToArray());
                }
            }
            catch (Exception ex) { if (!_closing) { _closing = true; Closed?.Invoke("Conexión cerrada: " + ex.Message); return; } }
            if (!_closing) { _closing = true; Closed?.Invoke("Conexión cerrada por el equipo remoto."); }
        }

        private void Raw(params byte[] b) { try { lock (this) _s.Write(b, 0, b.Length); } catch { } }

        private void Negotiate(byte verb, byte opt)
        {
            if (verb == DO)
            {
                if (opt == TTYPE || opt == SGA) Raw(IAC, WILL, opt);
                else if (opt == NAWS) { Raw(IAC, WILL, NAWS); _naws = true; SendNaws(); }
                else Raw(IAC, WONT, opt);
            }
            else if (verb == WILL)
            {
                if (opt == ECHO || opt == SGA) Raw(IAC, DO, opt);
                else Raw(IAC, DONT, opt);
            }
        }

        private void SubNegotiation(List<byte> sub)
        {
            if (sub.Count >= 2 && sub[0] == TTYPE && sub[1] == 1) // SEND
            {
                var t = Encoding.ASCII.GetBytes("XTERM");
                var msg = new List<byte> { IAC, SB, TTYPE, 0 };
                msg.AddRange(t);
                msg.Add(IAC); msg.Add(SE);
                Raw(msg.ToArray());
            }
        }

        private void SendNaws()
        {
            if (!_naws) return;
            Raw(IAC, SB, NAWS, (byte)(_cols >> 8), (byte)_cols, (byte)(_rows >> 8), (byte)_rows, IAC, SE);
        }

        public void Send(byte[] data)
        {
            if (_s == null) return;
            var l = new List<byte>(data.Length + 4);
            foreach (var b in data) { l.Add(b); if (b == IAC) l.Add(IAC); }
            try { lock (this) _s.Write(l.ToArray(), 0, l.Count); }
            catch (Exception ex) { if (!_closing) { _closing = true; Closed?.Invoke("Error al enviar: " + ex.Message); } }
        }

        public void Resize(int cols, int rows) { _cols = cols; _rows = rows; SendNaws(); }

        public void SendBreak() => Raw(IAC, 243);

        public void Dispose()
        {
            _closing = true;
            try { _tcp?.Close(); } catch { }
        }
    }

    public sealed class SerialSession : ITermSession
    {
        public event Action<byte[]> Data;
        public event Action<string> Closed;
        private readonly Profile _p;
        private SerialPort _port;
        private volatile bool _closing;
        public bool Connected => _port?.IsOpen == true;

        public SerialSession(Profile p) { _p = p; }

        public void Connect()
        {
            _port = new SerialPort(_p.ComPort, _p.Baud, _p.Parity, _p.DataBits, _p.StopBits)
            {
                Handshake = _p.Flow,
                ReadTimeout = SerialPort.InfiniteTimeout,
                WriteTimeout = 3000,
                Encoding = Encoding.UTF8,
                DtrEnable = true,
                RtsEnable = _p.Flow != Handshake.RequestToSend && _p.Flow != Handshake.RequestToSendXOnXOff
            };
            try { _port.Open(); }
            catch (UnauthorizedAccessException) { throw new Exception(_p.ComPort + " está en uso por otro programa (o sin permiso). Ciérralo e inténtalo de nuevo."); }
            catch (IOException ex) { throw new Exception("No se pudo abrir " + _p.ComPort + ": " + ex.Message); }
            _port.DataReceived += (s, e) =>
            {
                try
                {
                    var n = _port.BytesToRead;
                    if (n <= 0) return;
                    var b = new byte[n];
                    n = _port.Read(b, 0, n);
                    if (n > 0) Data?.Invoke(n == b.Length ? b : b.Take(n).ToArray());
                }
                catch (Exception ex) { Fail("Error de lectura: " + ex.Message); }
            };
        }

        private void Fail(string why)
        {
            if (_closing) return;
            _closing = true;
            Closed?.Invoke(why);
        }

        public void Send(byte[] data)
        {
            try { _port?.Write(data, 0, data.Length); }
            catch (Exception ex) { Fail(ex is InvalidOperationException ? _p.ComPort + " se ha desconectado." : "Error al enviar: " + ex.Message); }
        }

        public void Resize(int cols, int rows) { }

        /// <summary>Señal BREAK (300 ms): p. ej. para entrar en ROMMON de Cisco.</summary>
        public void SendBreak()
        {
            if (_port?.IsOpen != true) return;
            try { _port.BreakState = true; Thread.Sleep(300); _port.BreakState = false; } catch { }
        }

        public void Dispose()
        {
            _closing = true;
            try { if (_port?.IsOpen == true) _port.Close(); } catch { }
            try { _port?.Dispose(); } catch { }
        }
    }
}
