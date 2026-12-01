using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using NetDontLie.Net;

namespace NetDontLie.Ui
{
    /// <summary>
    /// Panel principal, siempre visible: tráfico de subida/bajada en tiempo real, latencias a
    /// varios destinos y la IP pública de salida.
    /// </summary>
    public sealed class DashboardPanel : Panel, IThemed
    {
        public event Action<string> TraceRequested;
        public event Action<string> PingRequested;
        /// <summary>Elementos de menú de apariencia que añade la ventana principal al botón Ajustes.</summary>
        public Func<ToolStripItem[]> AppearanceItems;

        private readonly Label _down = new Label(), _up = new Label(), _peak = new Label(), _ifName = new Label();
        private readonly ComboBox _adapter = new ComboBox();
        private readonly Graph _graph = new Graph(120);
        private readonly FlowLayoutPanel _tiles = new FlowLayoutPanel();
        private readonly Label _pubIp = new Label(), _pubOrg = new Label(), _pubLoc = new Label(), _local = new Label();
        private readonly System.Windows.Forms.Timer _timer = new System.Windows.Forms.Timer { Interval = 1000 };
        private readonly Stopwatch _sw = new Stopwatch();
        private readonly ToolTip _tip = new ToolTip();

        private NetworkInterface _primary;
        private string _speedIfId;
        private long _lastRx = -1, _lastTx = -1;
        private double _peakDown, _peakUp;
        private CancellationTokenSource _cts = new CancellationTokenSource();
        private DateTime _nextPublicIp = DateTime.MinValue;
        private bool _publicBusy;
        private string _publicIpText;
        private Func<Color> _pubIpColor = () => Theme.TextMain;

        /// <summary>Aplica los colores del panel principal (tienen tokens propios en el tema).</summary>
        public void ApplyTheme()
        {
            BackColor = Theme.PanelBack;
            ForeColor = Theme.TextMain;
            void Walk(Control c)
            {
                foreach (Control ch in c.Controls)
                {
                    switch (ch)
                    {
                        case Label l:
                            if (l.Tag as string == "dim") l.ForeColor = Theme.TextDim;
                            else if (l.Tag as string == "main") l.ForeColor = Theme.TextMain;
                            break;
                        case ComboBox cb: cb.BackColor = Theme.TileBack; cb.ForeColor = Theme.TextMain; break;
                        case Button b:
                            b.BackColor = Theme.TileBack; b.ForeColor = Theme.TextMain;
                            b.FlatAppearance.BorderColor = Theme.TileBorder;
                            b.FlatAppearance.MouseOverBackColor = Theme.Blend(Theme.TileBack, Theme.TextMain, 0.12);
                            break;
                        case Graph g: g.Invalidate(); break;
                        case LatencyTile t: t.Invalidate(); break;
                        default: ch.BackColor = Theme.PanelBack; break;
                    }
                    Walk(ch);
                }
            }
            Walk(this);
            _down.ForeColor = Theme.Down;
            _up.ForeColor = Theme.Up;
            _pubIp.ForeColor = _pubIpColor();
            Invalidate(true);
        }

        public DashboardPanel()
        {
            Dock = DockStyle.Top;
            Height = ComputeHeight();
            BackColor = Theme.PanelBack;
            ForeColor = Theme.TextMain;
            Padding = Theme.Pad(8);
            Theme.EnableDoubleBuffer(this);

            var table = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 1, BackColor = Theme.PanelBack };
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, Theme.S(TrafficWidth + 6)));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 38));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 62));
            table.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, Theme.S(PublicWidth + 6)));
            table.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            Controls.Add(table);

            table.Controls.Add(BuildTraffic(), 0, 0);
            _graph.Dock = DockStyle.Fill;
            _graph.Dark = true;
            _graph.Margin = Theme.Pad(4);
            _graph.AddSeries("Bajada", Theme.Down, true);
            _graph.AddSeries("Subida", Theme.Up, true);
            _graph.Format = v => NetInfo.FormatBits(v);
            _graph.MinScale = 100_000;
            _graph.Title = "últimos 2 min";
            table.Controls.Add(_graph, 1, 0);

            _tiles.Dock = DockStyle.Fill;
            _tiles.BackColor = Theme.PanelBack;
            _tiles.Margin = Theme.Pad(4);
            _tiles.WrapContents = true;
            _tiles.AutoScroll = false;
            _tiles.Resize += (s, e) => LayoutTiles();
            table.Controls.Add(_tiles, 2, 0);

            table.Controls.Add(BuildPublic(), 3, 0);

            _timer.Tick += (s, e) => Tick();
            NetworkChange.NetworkAddressChanged += OnNetworkChanged;
            NetworkChange.NetworkAvailabilityChanged += (s, e) => OnNetworkChanged(s, e);
        }

        public const int TrafficWidth = 240, PublicWidth = 300;

        /// <summary>Columna apilada de arriba abajo; cada línea mide el alto real de su fuente (vale para cualquier escala).</summary>
        private static FlowLayoutPanel Stack()
        {
            return new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                Margin = Padding.Empty,
                Padding = Padding.Empty,
                BackColor = Theme.PanelBack
            };
        }

        private static void Line(FlowLayoutPanel stack, Label l, string text, Font font, Color color, int width, int lines = 1)
        {
            l.Text = text;
            l.Font = font;
            l.ForeColor = color;
            l.AutoSize = false;
            l.AutoEllipsis = true;
            l.Margin = Padding.Empty;
            l.Padding = Padding.Empty;
            l.Size = new Size(Theme.S(width), font.Height * lines + Theme.S(2));
            l.Tag = color == Theme.TextDim ? "dim" : color == Theme.TextMain ? "main" : null;
            stack.Controls.Add(l);
        }

        /// <summary>Alto total del panel según las fuentes reales.</summary>
        public static int ComputeHeight()
        {
            var traffic = Theme.Small.Height * 3 + Theme.Huge.Height + Theme.Big.Height + Theme.Normal.Height + Theme.S(24);
            var pub = Theme.Small.Height * 5 + Theme.Big.Height + Theme.Small.Height + Theme.S(30);
            var tiles = (LatencyTile.TileHeight + Theme.S(6)) * 2 + Theme.S(10);
            return Math.Max(traffic, Math.Max(pub, tiles)) + Theme.S(16);
        }

        private Control BuildTraffic()
        {
            var st = Stack();
            st.Margin = Theme.Pad(0, 0, 6, 0);
            Line(st, new Label(), "TRÁFICO", Theme.Small, Theme.TextDim, TrafficWidth);
            Line(st, _down, "↓ -", Theme.Huge, Theme.Down, TrafficWidth);
            Line(st, _up, "↑ -", Theme.Big, Theme.Up, TrafficWidth);
            Line(st, _peak, "", Theme.Small, Theme.TextDim, TrafficWidth);
            Line(st, _ifName, "", Theme.Small, Theme.TextDim, TrafficWidth);
            _adapter.DropDownStyle = ComboBoxStyle.DropDownList;
            _adapter.FlatStyle = FlatStyle.Flat;
            _adapter.BackColor = Theme.TileBack;
            _adapter.ForeColor = Theme.TextMain;
            _adapter.Width = Theme.S(TrafficWidth - 6);
            _adapter.Margin = Theme.Pad(0, 4, 0, 0);
            _adapter.SelectedIndexChanged += (s, e) => { ResetCounters(); };
            _tip.SetToolTip(_adapter, "Adaptador del que se mide el tráfico");
            st.Controls.Add(_adapter);
            return st;
        }

        private Control BuildPublic()
        {
            var st = Stack();
            st.Margin = Theme.Pad(6, 0, 0, 0);
            Line(st, new Label(), "IP PÚBLICA DE SALIDA", Theme.Small, Theme.TextDim, PublicWidth);
            Line(st, _pubIp, "consultando…", Theme.Big, Theme.TextMain, PublicWidth);
            _pubIp.Cursor = Cursors.Hand;
            _pubIp.Click += (s, e) => CopyPublic();
            _tip.SetToolTip(_pubIp, "Clic para copiar");
            Line(st, _pubOrg, "", Theme.Small, Theme.TextDim, PublicWidth);
            Line(st, _pubLoc, "", Theme.Small, Theme.TextDim, PublicWidth);
            Line(st, _local, "", Theme.Small, Theme.TextMain, PublicWidth, 2);
            _local.Margin = Theme.Pad(0, 4, 0, 0);

            var buttons = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Theme.Pad(0, 4, 0, 0), Padding = Padding.Empty };
            var refresh = DarkButton("Actualizar");
            refresh.Click += (s, e) => { _nextPublicIp = DateTime.MinValue; RefreshPublicIp(); };
            var copy = DarkButton("Copiar");
            copy.Click += (s, e) => CopyPublic();
            var cfg = DarkButton("Ajustes…");
            cfg.Click += (s, e) =>
            {
                // Menú: ajustes del panel + apariencia (los elementos de tema los aporta la ventana principal)
                var m = new ContextMenuStrip();
                m.Items.Add("Destinos de latencia e IP pública…", null, (o, a) => OpenSettings());
                var extra = AppearanceItems?.Invoke();
                if (extra != null && extra.Length > 0)
                {
                    m.Items.Add(new ToolStripSeparator());
                    m.Items.AddRange(extra);
                }
                Theme.Apply(m);
                m.Show(cfg, new Point(0, cfg.Height));
            };
            buttons.Controls.AddRange(new Control[] { refresh, copy, cfg });
            st.Controls.Add(buttons);
            return st;
        }

        private static Button DarkButton(string text)
        {
            var b = new Button
            {
                Text = text,
                FlatStyle = FlatStyle.Flat,
                BackColor = Theme.TileBack,
                ForeColor = Theme.TextMain,
                Font = Theme.Small,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                MinimumSize = new Size(Theme.S(80), 0),
                Padding = Theme.Pad(4, 1, 4, 1),
                Margin = Theme.Pad(0, 0, 6, 0),
                UseVisualStyleBackColor = false
            };
            b.FlatAppearance.BorderColor = Theme.TileBorder;
            return b;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            RefreshInterfaces();
            BuildTiles();
            _timer.Start();
            _sw.Start();
            Tick();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _cts.Cancel();
                _timer.Dispose();
                NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
            }
            base.Dispose(disposing);
        }

        private void OnNetworkChanged(object sender, EventArgs e)
        {
            if (!IsHandleCreated) return;
            try
            {
                BeginInvoke((Action)(() =>
                {
                    RefreshInterfaces();
                    _nextPublicIp = DateTime.Now.AddSeconds(3);
                }));
            }
            catch { }
        }

        private sealed class IfItem
        {
            public string Id, Text;
            public override string ToString() => Text;
        }

        private void RefreshInterfaces()
        {
            _primary = NetInfo.GetPrimaryInterface();
            var selId = (_adapter.SelectedItem as IfItem)?.Id;
            _adapter.BeginUpdate();
            _adapter.Items.Clear();
            _adapter.Items.Add(new IfItem { Id = null, Text = "Automático (interfaz principal)" });
            foreach (var ni in NetInfo.GetUsableInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
                _adapter.Items.Add(new IfItem { Id = ni.Id, Text = ni.Name });
            var idx = 0;
            for (int i = 0; i < _adapter.Items.Count; i++)
                if (((IfItem)_adapter.Items[i]).Id == selId) idx = i;
            _adapter.SelectedIndex = idx;
            _adapter.EndUpdate();
            UpdateLocalInfo();
        }

        private void UpdateLocalInfo()
        {
            if (_primary == null) { _local.Text = "Sin conexión de red"; return; }
            var ip = NetInfo.GetIPv4(_primary).FirstOrDefault();
            var gw = NetInfo.GetGateway(_primary);
            var dns = NetInfo.GetDns(_primary).FirstOrDefault();
            _local.Text = $"Local: {ip?.Address}/{ip?.PrefixLength}   GW: {gw?.ToString() ?? "-"}\nDNS: {dns?.ToString() ?? "-"}   ({_primary.Name})";
        }

        private void ResetCounters()
        {
            _lastRx = _lastTx = -1;
            _peakDown = _peakUp = 0;
            _graph.Clear();
        }

        private NetworkInterface SpeedInterface()
        {
            var id = (_adapter.SelectedItem as IfItem)?.Id;
            if (id == null) return _primary;
            return NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.Id == id) ?? _primary;
        }

        private void Tick()
        {
            // Velocidad
            var ni = SpeedInterface();
            var elapsed = _sw.Elapsed.TotalSeconds;
            _sw.Restart();
            if (ni != null)
            {
                if (ni.Id != _speedIfId) { _speedIfId = ni.Id; _lastRx = _lastTx = -1; }
                try
                {
                    var st = ni.GetIPStatistics();
                    long rx = st.BytesReceived, tx = st.BytesSent;
                    if (_lastRx >= 0 && elapsed > 0.2 && rx >= _lastRx && tx >= _lastTx)
                    {
                        var down = (rx - _lastRx) * 8 / elapsed;
                        var up = (tx - _lastTx) * 8 / elapsed;
                        _peakDown = Math.Max(_peakDown, down);
                        _peakUp = Math.Max(_peakUp, up);
                        _down.Text = "↓ " + NetInfo.FormatBits(down);
                        _up.Text = "↑ " + NetInfo.FormatBits(up);
                        _peak.Text = "Pico ↓ " + NetInfo.FormatBits(_peakDown) + "  ↑ " + NetInfo.FormatBits(_peakUp);
                        _graph.Push(down, up);
                    }
                    _lastRx = rx; _lastTx = tx;
                    _ifName.Text = ni.Name + "  " + NetInfo.FormatSpeed(ni.Speed);
                }
                catch { _ifName.Text = ni.Name + " (sin datos)"; }
            }
            else
            {
                _down.Text = "↓ -"; _up.Text = "↑ -"; _ifName.Text = "Sin interfaz activa";
            }

            if (Settings.Current.PublicIpEnabled && DateTime.Now >= _nextPublicIp) RefreshPublicIp();
        }

        private async void RefreshPublicIp()
        {
            if (_publicBusy) return;
            if (!Settings.Current.PublicIpEnabled)
            {
                _pubIp.Text = "desactivada"; _pubOrg.Text = "Actívala en Ajustes"; _pubLoc.Text = "";
                return;
            }
            _publicBusy = true;
            _nextPublicIp = DateTime.Now.AddMinutes(Settings.Current.PublicIpRefreshMinutes);
            try
            {
                var info = await PublicIp.GetAsync(Settings.Current.PublicIpServices);
                var changed = _publicIpText != null && _publicIpText != info.Ip;
                _publicIpText = info.Ip;
                _pubIp.Text = info.Ip;
                _pubIpColor = changed ? (Func<Color>)(() => Theme.Warn) : () => Theme.TextMain;
                _pubIp.ForeColor = _pubIpColor();
                _pubOrg.Text = info.Org ?? "";
                _pubLoc.Text = (string.IsNullOrEmpty(info.Location) ? "" : info.Location + " · ") + "vía " + info.Source
                               + " · " + Theme.Now() + (changed ? " · ¡HA CAMBIADO!" : "");
            }
            catch (Exception ex)
            {
                _pubIp.Text = "sin respuesta";
                _pubIpColor = () => Theme.Bad;
                _pubIp.ForeColor = _pubIpColor();
                _pubOrg.Text = ex.InnerException?.Message ?? ex.Message;
                _pubLoc.Text = "Reintento en 1 min · " + Theme.Now();
                _nextPublicIp = DateTime.Now.AddMinutes(1);
            }
            finally { _publicBusy = false; }
        }

        private void CopyPublic()
        {
            if (_publicIpText != null) try { Clipboard.SetText(_publicIpText); } catch { }
        }

        // ---------- Latencias ----------

        private void BuildTiles()
        {
            _cts.Cancel();
            _cts = new CancellationTokenSource();
            var old = _tiles.Controls.Cast<Control>().ToArray();
            _tiles.Controls.Clear();
            foreach (var c in old) c.Dispose();
            foreach (var t in Settings.Current.LatencyTargets)
            {
                var tile = new LatencyTile(t.Key, t.Value);
                tile.DoubleClick += (s, e) => { if (tile.ResolvedHost != null) TraceRequested?.Invoke(tile.ResolvedHost); };
                var menu = new ContextMenuStrip();
                menu.Items.Add("Traza (tipo WinMTR) a este destino", null, (s, e) => { if (tile.ResolvedHost != null) TraceRequested?.Invoke(tile.ResolvedHost); });
                menu.Items.Add("Ping continuo a este destino", null, (s, e) => { if (tile.ResolvedHost != null) PingRequested?.Invoke(tile.ResolvedHost); });
                menu.Items.Add("Reiniciar estadísticas", null, (s, e) => tile.Reset());
                tile.ContextMenuStrip = menu;
                _tip.SetToolTip(tile, "Doble clic: traza a este destino · Clic derecho: más opciones");
                _tiles.Controls.Add(tile);
                LayoutTiles();
                var token = _cts.Token;
                Task.Run(() => PingLoop(tile, t.Value, token));
            }
        }

        /// <summary>Reparte los recuadros en dos filas (o una si no caben) ocupando todo el ancho disponible.</summary>
        private void LayoutTiles()
        {
            var tiles = _tiles.Controls.OfType<LatencyTile>().ToList();
            if (tiles.Count == 0 || _tiles.ClientSize.Width <= 0) return;
            var gap = Theme.S(6);
            var rows = _tiles.ClientSize.Height >= (LatencyTile.TileHeight + gap) * 2 && tiles.Count > 1 ? 2 : 1;
            var cols = (tiles.Count + rows - 1) / rows;
            var w = (_tiles.ClientSize.Width - cols * gap) / cols;
            w = Math.Max(Theme.S(120), Math.Min(Theme.S(260), w));
            _tiles.SuspendLayout();
            foreach (var t in tiles) t.Width = w;
            _tiles.ResumeLayout();
        }

        private string ResolveToken(string host)
        {
            var p = _primary;
            if (host == "{gateway}") return p == null ? null : NetInfo.GetGateway(p)?.ToString();
            if (host == "{dns}")
            {
                if (p == null) return null;
                var dns = NetInfo.GetDns(p);
                return (dns.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork) ?? dns.FirstOrDefault())?.ToString();
            }
            return host;
        }

        private async Task PingLoop(LatencyTile tile, string target, CancellationToken token)
        {
            IPAddress cached = null; string cachedFor = null; DateTime cacheUntil = DateTime.MinValue;
            using (var ping = new Ping())
            {
                while (!token.IsCancellationRequested)
                {
                    var started = DateTime.UtcNow;
                    double result = double.NaN;
                    string host = ResolveToken(target);
                    try
                    {
                        if (host != null)
                        {
                            if (cached == null || cachedFor != host || DateTime.UtcNow > cacheUntil)
                            {
                                cached = await NetInfo.ResolveAsync(host).ConfigureAwait(false);
                                cachedFor = host; cacheUntil = DateTime.UtcNow.AddSeconds(60);
                            }
                            if (target == "{dns}")
                                result = await DnsProbe.QueryAsync(cached).ConfigureAwait(false);
                            else
                            {
                                var r = await ping.SendPingAsync(cached, 1000).ConfigureAwait(false);
                                if (r.Status == IPStatus.Success) result = r.RoundtripTime;
                            }
                        }
                    }
                    catch { cached = null; }
                    var shown = host == null ? null : (cached?.ToString() == host || cached == null ? host : host + " (" + cached + ")");
                    if (shown != null && target == "{dns}") shown += " · consulta DNS";
                    tile.Post(result, shown, host != null);
                    var wait = 1000 - (int)(DateTime.UtcNow - started).TotalMilliseconds;
                    if (wait > 0) try { await Task.Delay(wait, token).ConfigureAwait(false); } catch { }
                }
            }
        }

        public void OpenSettings()
        {
            using (var dlg = new SettingsDialog())
            {
                if (dlg.ShowDialog(FindForm()) != DialogResult.OK) return;
            }
            BuildTiles();
            _nextPublicIp = DateTime.MinValue;
            if (!Settings.Current.PublicIpEnabled) RefreshPublicIp();
        }
    }

    /// <summary>Recuadro de latencia con valor actual, media, pérdida y minigráfica (ventana de 60 s).</summary>
    public sealed class LatencyTile : Control
    {
        private readonly string _name;
        private readonly Queue<double> _window = new Queue<double>();
        private string _host;
        private bool _hasTarget = true;
        private static int S(int v) => Theme.S(v);

        public static int TileWidth => Theme.S(176);
        /// <summary>Nombre + host + valor grande, con márgenes: depende del tamaño real de las fuentes.</summary>
        public static int TileHeight => Theme.S(4) + Theme.Bold.Height + Theme.Small.Height + Theme.Big.Height + Theme.S(6);
        public string ResolvedHost => _host?.Split(' ')[0];

        public LatencyTile(string name, string target)
        {
            _name = name;
            _host = target.StartsWith("{") ? "detectando…" : target;
            Size = new Size(TileWidth, TileHeight);
            Margin = Theme.Pad(0, 0, 6, 6);
            Cursor = Cursors.Hand;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw | ControlStyles.UserPaint, true);
        }

        public void Reset()
        {
            lock (_window) _window.Clear();
            Invalidate();
        }

        /// <summary>Llamado desde el hilo de ping.</summary>
        public void Post(double ms, string host, bool hasTarget)
        {
            lock (_window)
            {
                _window.Enqueue(ms);
                while (_window.Count > 60) _window.Dequeue();
            }
            if (!IsHandleCreated || IsDisposed) return;
            try
            {
                BeginInvoke((Action)(() =>
                {
                    _host = host ?? "no disponible";
                    _hasTarget = hasTarget;
                    Invalidate();
                }));
            }
            catch { }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Theme.TileBack);
            double[] pts;
            lock (_window) pts = _window.ToArray();
            var ok = pts.Where(p => !double.IsNaN(p)).ToArray();
            double last = pts.Length > 0 ? pts[pts.Length - 1] : double.NaN;
            double avg = ok.Length > 0 ? ok.Average() : double.NaN;
            double loss = pts.Length > 0 ? 100.0 * (pts.Length - ok.Length) / pts.Length : 0;
            var color = pts.Length == 0 || !_hasTarget ? Theme.TextDim : Theme.LatencyColor(last, loss);

            // Minigráfica de fondo
            if (ok.Length > 1)
            {
                double max = Math.Max(10, ok.Max() * 1.2);
                float step = (Width - 2) / 59f;
                float x0 = Width - 1 - (pts.Length - 1) * step;
                using (var pen = new Pen(Color.FromArgb(90, color), 1.2f))
                using (var lossPen = new Pen(Color.FromArgb(160, Theme.Bad), 2f))
                {
                    PointF? prev = null;
                    for (int i = 0; i < pts.Length; i++)
                    {
                        float x = x0 + i * step;
                        if (double.IsNaN(pts[i])) { g.DrawLine(lossPen, x, Height - 5, x, Height - 1); prev = null; continue; }
                        var pt = new PointF(x, Height - 2 - (float)(pts[i] / max * (Height - Theme.Bold.Height - Theme.Small.Height - S(8))));
                        if (prev != null) g.DrawLine(pen, prev.Value, pt);
                        prev = pt;
                    }
                }
            }

            using (var border = new Pen(Theme.TileBorder))
                g.DrawRectangle(border, 0, 0, Width - 1, Height - 1);
            using (var strip = new SolidBrush(color))
                g.FillRectangle(strip, 0, 0, 3, Height);
            using (var dim = new SolidBrush(Theme.TextDim))
            using (var main = new SolidBrush(Theme.TextMain))
            using (var val = new SolidBrush(color))
            {
                int yHost = S(3) + Theme.Bold.Height, yVal = yHost + Theme.Small.Height + S(1);
                g.DrawString(_name, Theme.Bold, main, new RectangleF(S(6), S(3), Width - S(10), Theme.Bold.Height));
                g.DrawString(_host ?? "", Theme.Small, dim, new RectangleF(S(6), yHost, Width - S(10), Theme.Small.Height));
                var text = !_hasTarget ? "-" : double.IsNaN(last) ? (pts.Length == 0 ? "…" : "pérdida") : LatencyStats.Ms(last) + " ms";
                g.DrawString(text, Theme.Big, val, S(3), yVal);
                if (pts.Length > 0 && _hasTarget)
                {
                    var s = "med " + LatencyStats.Ms(avg) + "\npérd " + loss.ToString("0") + "%";
                    var sz = g.MeasureString(s, Theme.Small);
                    g.DrawString(s, Theme.Small, dim, Width - sz.Width - 3, Height - sz.Height - 3);
                }
            }
        }
    }
}
