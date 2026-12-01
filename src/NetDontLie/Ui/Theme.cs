using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace NetDontLie.Ui
{
    public static partial class Theme
    {
        /// <summary>Factor de escala de pantalla (1 = 100 %, 1.5 = 150 %). Todas las medidas en píxeles pasan por S().</summary>
        public static readonly float Scale = ReadScale();

        private static float ReadScale()
        {
            try { using (var g = Graphics.FromHwnd(IntPtr.Zero)) return Math.Max(1f, g.DpiX / 96f); }
            catch { return 1f; }
        }

        public static int S(int v) => (int)Math.Round(v * Scale);
        public static Point P(int x, int y) => new Point(S(x), S(y));
        public static Size Sz(int w, int h) => new Size(S(w), S(h));
        public static Padding Pad(int all) => new Padding(S(all));
        public static Padding Pad(int l, int t, int r, int b) => new Padding(S(l), S(t), S(r), S(b));

        // Colores: vienen de la paleta activa (ver ThemeEngine.cs), así cambian al cambiar de tema.
        public static Color PanelBack => Current.PanelBack;
        public static Color TileBack => Current.TileBack;
        public static Color TileBorder => Current.TileBorder;
        public static Color TextMain => Current.TextMain;
        public static Color TextDim => Current.TextDim;
        public static Color Down => Current.Down;   // bajada
        public static Color Up => Current.Up;       // subida
        public static readonly Color Good = Color.FromArgb(46, 204, 113);
        public static readonly Color Warn = Color.FromArgb(241, 196, 15);
        public static Color Bad => IsDark ? Color.FromArgb(255, 110, 100) : Color.FromArgb(200, 40, 30);
        public static Color GridDark => Blend(TileBack, TextDim, 0.18);
        /// <summary>Verde/ámbar legibles sobre el fondo de las listas para resultados correctos o avisos.</summary>
        public static Color OkText => IsDark ? Color.FromArgb(95, 215, 125) : Color.FromArgb(0, 135, 60);
        public static Color WarnText => IsDark ? Color.FromArgb(240, 190, 70) : Color.FromArgb(176, 105, 0);

        public static readonly Font Normal = new Font("Segoe UI", 9f);
        public static readonly Font Small = new Font("Segoe UI", 8f);
        public static readonly Font Bold = new Font("Segoe UI", 9f, FontStyle.Bold);
        public static readonly Font Big = new Font("Segoe UI Semibold", 16f);
        public static readonly Font Huge = new Font("Segoe UI Semibold", 20f);
        public static readonly Font Mono = new Font("Consolas", 9.5f);

        public static Color LatencyColor(double ms, double lossPct)
        {
            if (double.IsNaN(ms) || lossPct >= 50) return Bad;
            if (ms >= 150 || lossPct >= 5) return Warn;
            return Good;
        }

        private static Icon _icon;

        public static Icon AppIcon
        {
            get
            {
                if (_icon != null) return _icon;
                try
                {
                    using (var s = typeof(Theme).Assembly.GetManifestResourceStream("ndl.ico"))
                        _icon = new Icon(s);
                }
                catch { _icon = SystemIcons.Application; }
                return _icon;
            }
        }

        public static Label Label(string text, Font font = null, Color? color = null)
        {
            return new Label
            {
                Text = text,
                AutoSize = true,
                Font = font ?? Normal,
                ForeColor = color ?? Fore,
                BackColor = Color.Transparent,
                Margin = Pad(3, 6, 3, 3)
            };
        }

        public static void SaveText(IWin32Window owner, string defaultName, string filter, string content)
        {
            using (var dlg = new SaveFileDialog { FileName = defaultName, Filter = filter })
            {
                if (dlg.ShowDialog(owner) != DialogResult.OK) return;
                File.WriteAllText(dlg.FileName, content, new System.Text.UTF8Encoding(true));
            }
        }

        public static void EnableDoubleBuffer(Control c)
        {
            typeof(Control).GetProperty("DoubleBuffered",
                    System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)
                ?.SetValue(c, true, null);
        }

        public static string Now() => DateTime.Now.ToString("HH:mm:ss");

        /// <summary>Barra de parámetros de una herramienta (fila de etiquetas + controles).</summary>
        public static FlowLayoutPanel Bar()
        {
            return new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                WrapContents = true,
                Padding = Pad(6, 6, 6, 4)
            };
        }

        public static void AddField(FlowLayoutPanel bar, string label, Control c, int width)
        {
            var l = Label(label);
            l.Margin = Pad(6, 7, 2, 3);
            c.Width = S(width);
            c.Margin = Pad(0, 3, 6, 3);
            bar.Controls.Add(l);
            bar.Controls.Add(c);
        }

        public static NumericUpDown Num(int min, int max, int value)
        {
            return new NumericUpDown { Minimum = min, Maximum = max, Value = value, TextAlign = HorizontalAlignment.Right };
        }

        public static Button Btn(string text, int width = 90)
        {
            return new Button { Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowOnly, MinimumSize = new Size(S(width), S(26)), Margin = Pad(3, 2, 3, 2), Padding = Pad(6, 0, 6, 0) };
        }

        public static ListView List(params (string name, int width)[] cols)
        {
            var lv = new ListView
            {
                Dock = DockStyle.Fill,
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
                HideSelection = false,
                Font = Normal
            };
            foreach (var c in cols) lv.Columns.Add(c.name, S(c.width));
            EnableDoubleBuffer(lv);
            return lv;
        }

        public static string ListToText(ListView lv, char sep)
        {
            var sb = new System.Text.StringBuilder();
            var cols = new System.Collections.Generic.List<string>();
            foreach (ColumnHeader c in lv.Columns) cols.Add(Quote(c.Text, sep));
            sb.AppendLine(string.Join(sep.ToString(), cols));
            foreach (ListViewItem it in lv.Items)
            {
                var cells = new System.Collections.Generic.List<string>();
                foreach (ListViewItem.ListViewSubItem si in it.SubItems) cells.Add(Quote(si.Text, sep));
                sb.AppendLine(string.Join(sep.ToString(), cells));
            }
            return sb.ToString();
        }

        private static string Quote(string s, char sep) =>
            sep == ';' && (s.Contains(";") || s.Contains("\"")) ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }
}
