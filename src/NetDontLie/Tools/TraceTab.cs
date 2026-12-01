using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using NetDontLie.Net;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>
    /// Traza continua al estilo WinMTR: un hilo por salto envía ecos ICMP con TTL creciente y
    /// las estadísticas de cada salto (pérdida, última, mín/med/máx, desviación) se actualizan al instante.
    /// </summary>
    public sealed class TraceTab : UserControl
    {
        private readonly TextBox _host = new TextBox();
        private readonly NumericUpDown _interval = Theme.Num(200, 60000, 1000);
        private readonly NumericUpDown _maxHops = Theme.Num(1, 64, 30);
        private readonly NumericUpDown _timeout = Theme.Num(200, 10000, 2000);
        private readonly NumericUpDown _size = Theme.Num(0, 8000, 64);
        private readonly CheckBox _dns = new CheckBox { Text = "Resolver nombres", AutoSize = true, Checked = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly Button _start = Theme.Btn("Iniciar");
        private readonly ListView _list = Theme.List(("Nº", 40), ("Host", 260), ("IP", 120), ("Pérd. %", 65), ("Env.", 55), ("Rec.", 55),
            ("Última", 60), ("Mín", 60), ("Med", 60), ("Máx", 60), ("Desv.", 60), ("Jitter", 60), ("Estado", 140));
        private readonly Label _status = new Label();
        private readonly Graph _graph = new Graph(180);
        private readonly System.Windows.Forms.Timer _ui = new System.Windows.Forms.Timer { Interval = 500 };
        private Session _session;

        public TraceTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;
            var bar = Theme.Bar();
            Theme.AddField(bar, "Destino", _host, 220);
            Theme.AddField(bar, "Intervalo ms", _interval, 70);
            Theme.AddField(bar, "Máx. saltos", _maxHops, 55);
            Theme.AddField(bar, "Timeout ms", _timeout, 65);
            Theme.AddField(bar, "Tamaño", _size, 60);
            bar.Controls.Add(_dns);
            bar.Controls.Add(_start);
            var reset = Theme.Btn("Reiniciar estad.", 115);
            reset.Click += (s, e) => _session?.ResetStats();
            var copy = Theme.Btn("Copiar texto", 100);
            copy.Click += (s, e) => { try { Clipboard.SetText(AsText()); } catch { } };
            var save = Theme.Btn("Guardar…");
            save.Click += (s, e) => Theme.SaveText(FindForm(), "traza.csv", "CSV (*.csv)|*.csv|Texto (*.txt)|*.txt", Theme.ListToText(_list, ';'));
            bar.Controls.AddRange(new Control[] { reset, copy, save });
            _start.Click += (s, e) => Toggle();
            _host.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; if (_session == null) Toggle(); } };

            _status.Tag = "semantic";
            _status.Dock = DockStyle.Top;
            _status.Height = Theme.S(24);
            _status.TextAlign = ContentAlignment.MiddleLeft;
            _status.Padding = Theme.Pad(8, 0, 0, 0);
            _status.ForeColor = Theme.Muted;
            _status.Text = "Traza continua (solo IPv4). Selecciona un salto para ver su gráfica de latencia.";
            _graph.Dock = DockStyle.Bottom;
            _graph.Height = Theme.S(120);
            _graph.AddSeries("ms", Theme.Up);
            _graph.Format = v => v.ToString("0") + " ms";
            _graph.MinScale = 10;
            _list.SelectedIndexChanged += (s, e) => RedrawGraph();

            Controls.Add(_list);
            Controls.Add(_graph);
            Controls.Add(_status);
            Controls.Add(bar);
            _ui.Tick += (s, e) => RefreshView();
        }

        public void StartFor(string host)
        {
            if (_session != null) Stop();
            _host.Text = host;
            Toggle();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _session?.Stop();
            base.Dispose(disposing);
        }

        private async void Toggle()
        {
            if (_session != null) { Stop(); return; }
            var host = _host.Text.Trim();
            if (host.Length == 0) { _host.Focus(); return; }
            IPAddress ip;
            _start.Enabled = false;
            try { ip = await NetInfo.ResolveAsync(host); }
            catch (Exception ex) { _status.Text = "No se pudo resolver " + host + ": " + ex.Message; _status.ForeColor = Theme.Bad; return; }
            finally { _start.Enabled = true; }
            if (ip.AddressFamily != AddressFamily.InterNetwork)
            {
                _status.Text = host + " solo tiene dirección IPv6; esta versión de la traza solo admite IPv4.";
                _status.ForeColor = Theme.Bad;
                return;
            }
            _list.Items.Clear();
            _graph.Clear();
            _session = new Session(ip, (int)_maxHops.Value, (int)_interval.Value, (int)_timeout.Value, (int)_size.Value);
            _session.Start();
            _status.ForeColor = Theme.Fore;
            _status.Text = "Trazando " + (host == ip.ToString() ? host : host + " [" + ip + "]") + " desde " + Theme.Now() + "…";
            _start.Text = "Detener";
            _ui.Start();
        }

        private void Stop()
        {
            _session?.Stop();
            _ui.Stop();
            RefreshView();
            _session = null;
            _start.Text = "Iniciar";
            _status.Text += "  Detenida a las " + Theme.Now() + ".";
        }

        private void RefreshView()
        {
            var s = _session;
            if (s == null) return;
            var hops = s.Snapshot();
            int last = Math.Min(s.TargetHop, s.MaxHops);
            if (last == int.MaxValue || s.TargetHop == int.MaxValue)
            {
                // Destino aún no alcanzado: mostrar hasta el último salto que haya respondido (+1).
                int lastReply = 0;
                for (int i = 0; i < hops.Length; i++) if (hops[i].Stats.Received > 0) lastReply = i + 1;
                last = Math.Min(s.MaxHops, Math.Max(1, lastReply + 1));
            }

            _list.BeginUpdate();
            while (_list.Items.Count > last) _list.Items.RemoveAt(_list.Items.Count - 1);
            for (int i = 0; i < last; i++)
            {
                var h = hops[i];
                var st = h.Stats;
                if (h.Address != null && _dns.Checked && h.HostName == null && !h.ResolveStarted) s.ResolveName(i + 1);
                string host = h.Address == null ? (st.Sent == 0 ? "…" : "sin respuesta") : (_dns.Checked && h.HostName != null ? h.HostName : h.Address.ToString());
                if (h.AddressCount > 1) host += "  (" + h.AddressCount + " IP distintas)";
                var cells = new[]
                {
                    (i + 1).ToString(), host, h.Address?.ToString() ?? "", st.Sent == 0 ? "" : st.LossPct.ToString("0"),
                    st.Sent.ToString(), st.Received.ToString(), LatencyStats.Ms(st.Last), LatencyStats.Ms(st.Min),
                    LatencyStats.Ms(st.Avg), LatencyStats.Ms(st.Max), LatencyStats.Ms(st.StdDev), LatencyStats.Ms(st.Jitter),
                    h.LastStatus
                };
                ListViewItem it;
                if (i < _list.Items.Count)
                {
                    it = _list.Items[i];
                    for (int c = 0; c < cells.Length; c++) if (it.SubItems[c].Text != cells[c]) it.SubItems[c].Text = cells[c];
                }
                else
                {
                    it = new ListViewItem(cells) { UseItemStyleForSubItems = false };
                    _list.Items.Add(it);
                }
                var lossColor = st.Sent == 0 || h.Address == null ? Theme.Muted
                    : st.LossPct >= 50 ? Theme.Bad : st.LossPct > 0 ? Theme.WarnText : Theme.OkText;
                it.SubItems[3].ForeColor = lossColor;
                it.ForeColor = h.Address == null ? Theme.Muted : Theme.Fore;
            }
            _list.EndUpdate();
            RedrawGraph();
        }

        private void RedrawGraph()
        {
            var s = _session;
            if (s == null || _list.SelectedIndices.Count == 0) return;
            var idx = _list.SelectedIndices[0];
            _graph.Title = "Salto " + (idx + 1);
            _graph.Clear();
            foreach (var v in s.History(idx + 1)) _graph.Push(v);
        }

        private string AsText()
        {
            var sb = new StringBuilder();
            sb.AppendLine(_status.Text);
            sb.AppendLine(string.Format("{0,-3} {1,-45} {2,6} {3,5} {4,5} {5,7} {6,7} {7,7} {8,7}", "Nº", "Host", "Pérd%", "Env", "Rec", "Última", "Mín", "Med", "Máx"));
            foreach (ListViewItem it in _list.Items)
            {
                var c = it.SubItems;
                var host = c[1].Text + (c[2].Text.Length > 0 && c[2].Text != c[1].Text ? " (" + c[2].Text + ")" : "");
                sb.AppendLine(string.Format("{0,-3} {1,-45} {2,6} {3,5} {4,5} {5,7} {6,7} {7,7} {8,7}",
                    c[0].Text, host.Length > 45 ? host.Substring(0, 45) : host, c[3].Text, c[4].Text, c[5].Text, c[6].Text, c[7].Text, c[8].Text, c[9].Text));
            }
            return sb.ToString();
        }

        // ------------------------------------------------------------------

        private sealed class Hop
        {
            public LatencyStats Stats = new LatencyStats();
            public IPAddress Address;
            public readonly HashSet<string> Seen = new HashSet<string>();
            public int AddressCount => Seen.Count;
            public string HostName;
            public bool ResolveStarted;
            public string LastStatus = "";
            public readonly Queue<double> History = new Queue<double>();

            public Hop Copy() => new Hop
            {
                Stats = Stats.Clone(), Address = Address, HostName = HostName, ResolveStarted = ResolveStarted, LastStatus = LastStatus
            }.WithSeen(Seen);

            private Hop WithSeen(HashSet<string> s) { foreach (var x in s) Seen.Add(x); return this; }
        }

        private sealed class Session
        {
            private readonly IPAddress _dest;
            public readonly int MaxHops;
            private readonly int _interval, _timeout, _size;
            private readonly Hop[] _hops;
            private readonly List<Thread> _threads = new List<Thread>();
            private volatile bool _running;
            private int _targetHop = int.MaxValue;
            public int TargetHop => Volatile.Read(ref _targetHop);

            public Session(IPAddress dest, int maxHops, int interval, int timeout, int size)
            {
                _dest = dest; MaxHops = maxHops; _interval = interval; _timeout = timeout; _size = size;
                _hops = Enumerable.Range(0, maxHops).Select(_ => new Hop()).ToArray();
            }

            public void Start()
            {
                _running = true;
                for (int ttl = 1; ttl <= MaxHops; ttl++)
                {
                    var t = new Thread(HopLoop) { IsBackground = true, Name = "hop" + ttl };
                    _threads.Add(t);
                    t.Start(ttl);
                }
            }

            public void Stop() => _running = false;

            public void ResetStats()
            {
                lock (_hops)
                    for (int i = 0; i < _hops.Length; i++)
                    {
                        _hops[i].Stats = new LatencyStats();
                        _hops[i].History.Clear();
                    }
            }

            public Hop[] Snapshot()
            {
                lock (_hops) return _hops.Select(h => h.Copy()).ToArray();
            }

            public double[] History(int ttl)
            {
                lock (_hops) return _hops[ttl - 1].History.ToArray();
            }

            public async void ResolveName(int ttl)
            {
                IPAddress ip;
                lock (_hops)
                {
                    if (_hops[ttl - 1].ResolveStarted) return;
                    _hops[ttl - 1].ResolveStarted = true;
                    ip = _hops[ttl - 1].Address;
                }
                var name = await NetInfo.ReverseAsync(ip).ConfigureAwait(false);
                lock (_hops)
                {
                    var h = _hops[ttl - 1];
                    if (h.Address != null && h.Address.Equals(ip)) h.HostName = name ?? ip.ToString();
                }
            }

            private void HopLoop(object state)
            {
                var ttl = (int)state;
                // Escalonar el arranque para no lanzar todos los saltos en el mismo instante.
                Thread.Sleep((ttl - 1) * 15);
                using (var icmp = new IcmpNative())
                {
                    while (_running)
                    {
                        var started = Environment.TickCount;
                        if (ttl <= TargetHop)
                        {
                            IcmpNative.Result r;
                            try { r = icmp.Send(_dest, (byte)ttl, _timeout, _size); }
                            catch { r = new IcmpNative.Result { Status = IcmpNative.IP_REQ_TIMED_OUT }; }
                            if (!_running) break;
                            Record(ttl, r);
                        }
                        var wait = _interval - (Environment.TickCount - started);
                        while (wait > 0 && _running) { Thread.Sleep(Math.Min(wait, 100)); wait -= 100; }
                    }
                }
            }

            private void Record(int ttl, IcmpNative.Result r)
            {
                if (r.ReachedTarget)
                {
                    int cur;
                    while (ttl < (cur = Volatile.Read(ref _targetHop)))
                        if (Interlocked.CompareExchange(ref _targetHop, ttl, cur) == cur) break;
                }
                lock (_hops)
                {
                    var h = _hops[ttl - 1];
                    if (r.Replied)
                    {
                        h.Stats.Add(r.Rtt);
                        if (h.Address == null || !h.Address.Equals(r.From))
                        {
                            h.Address = r.From;
                            h.HostName = null;
                            h.ResolveStarted = false;
                        }
                        h.Seen.Add(r.From.ToString());
                        h.History.Enqueue(r.Rtt);
                    }
                    else
                    {
                        h.Stats.AddLoss();
                        h.History.Enqueue(double.NaN);
                    }
                    while (h.History.Count > 180) h.History.Dequeue();
                    h.LastStatus = IcmpNative.StatusText(r.Status);
                }
            }
        }
    }
}
