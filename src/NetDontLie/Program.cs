using System;
using System.Net;
using System.Threading;
using System.Windows.Forms;
using NetDontLie.Net;

namespace NetDontLie
{
    internal static class Program
    {
        public const string AppName = "Net Don't Lie";

        public static string Version
        {
            get
            {
                var v = typeof(Program).Assembly.GetName().Version;
                return $"{v.Major}.{v.Minor}.{v.Build}";
            }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            AppDomain.CurrentDomain.AssemblyResolve += ResolveEmbedded;
            // Instancia elevada que solo ejecuta los comandos de red pedidos y termina.
            if (args.Length >= 1 && args[0] == Elevation.ElevatedVerb)
                return Elevation.RunElevatedFromArgs(args);

            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) => ShowError(e.Exception);
            AppDomain.CurrentDomain.UnhandledException += (s, e) => ShowError(e.ExceptionObject as Exception);

            Ui.Theme.LoadFromSettings();
            Application.Run(new MainForm());
            return 0;
        }

        private static readonly System.Collections.Generic.Dictionary<string, System.Reflection.Assembly> Loaded =
            new System.Collections.Generic.Dictionary<string, System.Reflection.Assembly>();

        /// <summary>Carga las DLL de dependencias incrustadas en el propio .exe (recurso "lib.Nombre.dll").</summary>
        private static System.Reflection.Assembly ResolveEmbedded(object sender, ResolveEventArgs e)
        {
            var name = new System.Reflection.AssemblyName(e.Name).Name;
            lock (Loaded)
            {
                if (Loaded.TryGetValue(name, out var a)) return a;
                using (var s = typeof(Program).Assembly.GetManifestResourceStream("lib." + name + ".dll"))
                {
                    if (s == null) return null;
                    var buf = new byte[s.Length];
                    var read = 0;
                    while (read < buf.Length) read += s.Read(buf, read, buf.Length - read);
                    a = System.Reflection.Assembly.Load(buf);
                    Loaded[name] = a;
                    return a;
                }
            }
        }

        private static int _showingError;

        private static void ShowError(Exception ex)
        {
            if (ex == null || Interlocked.Exchange(ref _showingError, 1) == 1) return;
            try
            {
                MessageBox.Show("Se ha producido un error inesperado:\n\n" + ex.Message + "\n\n" + ex.GetType().Name,
                    AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { Interlocked.Exchange(ref _showingError, 0); }
        }
    }
}
