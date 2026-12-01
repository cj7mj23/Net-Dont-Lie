using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using NetDontLie.Capture;
using Decoder = NetDontLie.Capture.Decoder;
using NetDontLie.Net;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>Analizador de paquetes al estilo Wireshark: captura, filtro, detalle por capas, hex, flujo TCP y resumen.</summary>
    public sealed class CaptureTab : UserControl
    {
        private const int MaxPackets = 300_000;

        private readonly ComboBox _iface = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly CheckBox _promisc = new CheckBox { Text = "Promiscuo", AutoSize = true, Checked = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly TextBox _bpf = new TextBox();
        private readonly Button _start = Theme.Btn("Iniciar captura", 120);
        private readonly TextBox _filter = new TextBox();
        private readonly Button _apply = Theme.Btn("Aplicar", 70);
        private readonly CheckBox _autoScroll = new CheckBox { Text = "Desplazamiento automático", AutoSize = true, Checked = true, Margin = Theme.Pad(6, 6, 6, 3) };
        private readonly Label _mode = new Label();
        private readonly Label _count = new Label();
        private readonly ListView _list = Theme.List(("Nº", 60), ("Tiempo", 90), ("Origen", 190), ("Destino", 190), ("Protocolo", 80), ("Longitud", 70), ("Info", 700));
        private readonly TreeView _tree = new TreeView();
        private readonly RichTextBox _hex = new RichTextBox();
        private readonly ToolTip _tip = new ToolTip();
        private readonly System.Windows.Forms.Timer _drain = new System.Windows.Forms.Timer { Interval = 250 };

        private readonly List<Packet> _packets = new List<Packet>();
        private readonly List<int> _view = new List<int>();
        private readonly ConcurrentQueue<(Packet p, Decoded d)> _queue = new ConcurrentQueue<(Packet, Decoded)>();
        private DisplayFilter _activeFilter;
        private ICapturer _capturer;
        private Thread _thread;
        private volatile bool _stop;
        private int _nextNo = 1;
        private long _bytes;
        private DateTime _first = DateTime.MinValue;
        private Packet _selected;

        public CaptureTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;

            var bar1 = Theme.Bar();
            Theme.AddField(bar1, "Interfaz", _iface, 330);
            bar1.Controls.Add(_promisc);
            Theme.AddField(bar1, "Filtro de captura", _bpf, 170);
            _tip.SetToolTip(_bpf, "Sintaxis BPF como en Wireshark/tcpdump, p. ej.: host 192.168.1.1 and port 443 (solo con Npcap)");
            bar1.Controls.Add(_start);
            var clear = Theme.Btn("Limpiar");
            var open = Theme.Btn("Abrir .pcap…", 100);
            var save = Theme.Btn("Guardar .pcap…", 110);
            var follow = Theme.Btn("Seguir flujo TCP", 120);
            var summary = Theme.Btn("Resumen", 80);
            var refresh = Theme.Btn("↻", 30);
            _tip.SetToolTip(refresh, "Volver a buscar interfaces");
            bar1.Controls.AddRange(new Control[] { clear, open, save, follow, summary, refresh });

            var bar2 = Theme.Bar();
            Theme.AddField(bar2, "Filtro de visualización", _filter, 420);
            _tip.SetToolTip(_filter, "Ej.: tcp.port == 443 · ip.addr == 192.168.1.0/24 · dns · !arp · tls.sni contains google · http and ip.src == 10.0.0.5");
            var reset = Theme.Btn("Quitar", 60);
            var quick = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = Theme.S(150), Margin = Theme.Pad(6, 3, 3, 3) };
            quick.Items.AddRange(new object[] { "Filtros rápidos…", "dns", "tcp.flags.syn == 1 and tcp.flags.ack == 0", "tcp.flags.rst == 1",
                "icmp or icmpv6", "arp", "dhcp", "http", "tls.handshake.type == 1", "!(arp or dns or mdns or ssdp)", "udp and !dns", "frame.len > 1400" });
            quick.SelectedIndex = 0;
            quick.SelectedIndexChanged += (s, e) => { if (quick.SelectedIndex > 0) { _filter.Text = quick.SelectedItem.ToString(); ApplyFilter(); quick.SelectedIndex = 0; } };
            bar2.Controls.AddRange(new Control[] { _apply, reset, quick, _autoScroll });
            _count.AutoSize = true;
            _count.Margin = Theme.Pad(10, 7, 3, 3);
            _count.Font = Theme.Bold;
            bar2.Controls.Add(_count);

            _mode.Tag = "semantic";
            _filter.Tag = "filter";
            _mode.Dock = DockStyle.Top;
            _mode.AutoSize = false;
            _mode.Height = Theme.Small.Height * 2 + Theme.S(6);
            _mode.Padding = Theme.Pad(8, 2, 8, 2);
            _mode.Font = Theme.Small;
            _mode.Cursor = Cursors.Hand;
            _mode.Click += (s, e) => { if (!Npcap.Available) try { System.Diagnostics.Process.Start("https://npcap.com/#download"); } catch { } };

            // Lista arriba; abajo árbol de detalle a la izquierda y volcado hexadecimal a la derecha
            _list.VirtualMode = true;
            _list.VirtualListSize = 0;
            _list.RetrieveVirtualItem += OnRetrieveItem;
            _list.SelectedIndexChanged += (s, e) => ShowSelected();
            _list.ContextMenuStrip = BuildMenu();
            _tree.Dock = DockStyle.Fill;
            _tree.Font = Theme.Normal;
            _tree.HideSelection = false;
            _tree.AfterSelect += (s, e) => HighlightNode(e.Node?.Tag as Node);
            _hex.Dock = DockStyle.Fill;
            _hex.ReadOnly = true;
            _hex.Font = Theme.Mono;
            _hex.WordWrap = false;
            _hex.DetectUrls = false;
            _hex.BorderStyle = BorderStyle.None;

            var bottom = new SplitContainer { Dock = DockStyle.Fill, Panel1MinSize = 80, Panel2MinSize = 80 };
            bottom.Panel1.Controls.Add(_tree);
            bottom.Panel2.Controls.Add(_hex);
            var main = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, Panel1MinSize = 80, Panel2MinSize = 80 };
            main.Panel1.Controls.Add(_list);
            main.Panel2.Controls.Add(bottom);
            Load += (s, e) =>
            {
                try { main.SplitterDistance = Math.Max(100, main.Height * 55 / 100); } catch { }
                try { bottom.SplitterDistance = Math.Max(100, bottom.Width * 52 / 100); } catch { }
            };

            Controls.Add(main);
            Controls.Add(_mode);
            Controls.Add(bar2);
            Controls.Add(bar1);

            _start.Click += (s, e) => { if (_capturer == null) StartCapture(); else StopCapture(); };
            clear.Click += (s, e) => ClearAll();
            open.Click += (s, e) => OpenFile();
            save.Click += (s, e) => SaveFile();
            follow.Click += (s, e) => FollowStream();
            summary.Click += (s, e) => ShowSummary();
            refresh.Click += (s, e) => LoadDevices();
            _apply.Click += (s, e) => ApplyFilter();
            reset.Click += (s, e) => { _filter.Text = ""; ApplyFilter(); };
            _filter.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; ApplyFilter(); } };
            _filter.TextChanged += (s, e) => ValidateFilterBox();
            _drain.Tick += (s, e) => Drain();
            UpdateCount();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            LoadDevices();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) StopCapture();
            base.Dispose(disposing);
        }

        private void LoadDevices()
        {
            _iface.Items.Clear();
            List<CaptureDevice> devs;
            string err = null;
            try { devs = Npcap.Available ? Npcap.Devices() : RawCapturer.Devices(); }
            catch (Exception ex) { devs = RawCapturer.Devices(); err = ex.Message; }
            foreach (var d in devs) _iface.Items.Add(d);
            if (_iface.Items.Count > 0)
            {
                var primary = NetInfo.GetPrimaryInterface();
                var idx = devs.FindIndex(d => primary != null && (d.Id.IndexOf(primary.Id, StringComparison.OrdinalIgnoreCase) >= 0 || d.Name.StartsWith(primary.Name + " ")));
                _iface.SelectedIndex = Math.Max(0, idx);
            }
            _promisc.Enabled = _bpf.Enabled = Npcap.Available;
            if (Npcap.Available)
            {
                _mode.Text = "Npcap detectado (" + Npcap.Version + "): captura completa con capa Ethernet, IPv6 y filtro de captura BPF." +
                             (err != null ? "  Aviso: " + err : "");
                _mode.ForeColor = Theme.OkText;
            }
            else
            {
                _mode.Text = "Npcap no está instalado: modo básico con sockets de Windows (requiere administrador, solo IPv4, sin capa Ethernet).\n" +
                             "Para captura completa instala Npcap (gratuito, el mismo que usa Wireshark): haz clic aquí para abrir npcap.com.";
                _mode.ForeColor = Theme.WarnText;
            }
        }

        // ---------------- captura ----------------

        private void StartCapture()
        {
            var dev = _iface.SelectedItem as CaptureDevice;
            if (dev == null) { MessageBox.Show(this, "No hay interfaces disponibles.", "Captura", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            try
            {
                _capturer = dev.IsNpcap ? new Npcap.Capturer(dev.Id, _promisc.Checked, _bpf.Text) : (ICapturer)new RawCapturer(dev.Id);
            }
            catch (Exception ex)
            {
                _capturer = null;
                var r = MessageBox.Show(this, ex.Message + (Elevation.IsAdmin ? "" : "\n\n¿Reiniciar NDL como administrador?"), "No se pudo iniciar la captura",
                    Elevation.IsAdmin ? MessageBoxButtons.OK : MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (r == DialogResult.Yes && Elevation.RestartAsAdmin()) FindForm()?.Close();
                return;
            }
            _stop = false;
            var cap = _capturer;
            _thread = new Thread(() =>
            {
                try
                {
                    cap.Run(p =>
                    {
                        var d = Decoder.Decode(p, false);
                        p.ApplySummary(d);
                        _queue.Enqueue((p, d));
                    }, () => _stop);
                }
                catch (Exception ex)
                {
                    try { BeginInvoke((Action)(() => MessageBox.Show(this, "La captura se ha detenido: " + ex.Message, "Captura", MessageBoxButtons.OK, MessageBoxIcon.Warning))); } catch { }
                }
            }) { IsBackground = true, Name = "captura" };
            _thread.Start();
            _drain.Start();
            _start.Text = "Detener captura";
            _iface.Enabled = _promisc.Enabled = _bpf.Enabled = false;
        }

        private void StopCapture()
        {
            if (_capturer == null) return;
            _stop = true;
            _thread?.Join(1500);
            _capturer.Dispose();
            _capturer = null;
            Drain();
            _drain.Stop();
            _start.Text = "Iniciar captura";
            _iface.Enabled = true;
            _promisc.Enabled = _bpf.Enabled = Npcap.Available;
        }

        private void Drain()
        {
            if (_queue.IsEmpty) { UpdateCount(); return; }
            bool added = false;
            while (_queue.TryDequeue(out var item))
            {
                if (_packets.Count >= MaxPackets)
                {
                    StopCaptureLater("Se ha llegado al máximo de " + MaxPackets.ToString("N0") + " paquetes. Guarda la captura o límpiala para seguir.");
                    break;
                }
                var p = item.p;
                p.No = _nextNo++;
                if (_first == DateTime.MinValue) _first = p.Time;
                _bytes += p.OrigLen;
                _packets.Add(p);
                if (_activeFilter == null || _activeFilter.Match(item.d, p))
                {
                    _view.Add(_packets.Count - 1);
                    added = true;
                }
            }
            if (added)
            {
                _list.VirtualListSize = _view.Count;
                if (_autoScroll.Checked && _view.Count > 0 && _list.SelectedIndices.Count == 0) _list.EnsureVisible(_view.Count - 1);
            }
            UpdateCount();
        }

        private void StopCaptureLater(string msg)
        {
            BeginInvoke((Action)(() =>
            {
                StopCapture();
                MessageBox.Show(this, msg, "Captura", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }));
        }

        private void UpdateCount()
        {
            var stats = _capturer?.Stats;
            _count.Text = $"Paquetes: {_packets.Count:N0}  ·  Mostrados: {_view.Count:N0}  ·  {NetInfo.FormatBytes(_bytes)}" +
                          (_capturer != null ? "  ·  capturando…" : "") + (string.IsNullOrEmpty(stats) ? "" : "  ·  " + stats);
        }

        private void ClearAll()
        {
            if (_packets.Count > 0 && _capturer == null &&
                MessageBox.Show(this, "¿Borrar los " + _packets.Count.ToString("N0") + " paquetes capturados?", "Limpiar", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
                return;
            while (_queue.TryDequeue(out _)) { }
            _packets.Clear();
            _view.Clear();
            _list.VirtualListSize = 0;
            _nextNo = 1;
            _bytes = 0;
            _first = DateTime.MinValue;
            _selected = null;
            _tree.Nodes.Clear();
            _hex.Clear();
            UpdateCount();
        }

        // ---------------- lista ----------------

        private void OnRetrieveItem(object sender, RetrieveVirtualItemEventArgs e)
        {
            if (e.ItemIndex < 0 || e.ItemIndex >= _view.Count) { e.Item = new ListViewItem(new[] { "", "", "", "", "", "", "" }); return; }
            var p = _packets[_view[e.ItemIndex]];
            var rel = _first == DateTime.MinValue ? 0 : (p.Time - _first).TotalSeconds;
            var it = new ListViewItem(new[] { p.No.ToString(), rel.ToString("0.000000"), p.Src, p.Dst, p.Proto, p.OrigLen.ToString(), p.Info });
            if (Theme.IsDark)
            {
                it.BackColor = Theme.Blend(p.Back, Theme.Back, 0.78);
                it.ForeColor = p.Fore == Color.Black ? Theme.Fore : Theme.Blend(p.Fore, Color.White, 0.5);
            }
            else
            {
                it.BackColor = p.Back;
                it.ForeColor = p.Fore;
            }
            e.Item = it;
        }

        private Packet SelectedPacket =>
            _list.SelectedIndices.Count == 0 || _list.SelectedIndices[0] >= _view.Count ? null : _packets[_view[_list.SelectedIndices[0]]];

        private void ShowSelected()
        {
            var p = SelectedPacket;
            if (p == null || p == _selected) return;
            _selected = p;
            var d = Decoder.Decode(p, true);
            _tree.BeginUpdate();
            _tree.Nodes.Clear();
            foreach (var n in d.Root.Children)
            {
                var tn = ToTree(n);
                _tree.Nodes.Add(tn);
            }
            foreach (TreeNode tn in _tree.Nodes) tn.Expand();
            if (_tree.Nodes.Count > 0) _tree.Nodes[_tree.Nodes.Count - 1].ExpandAll();
            _tree.EndUpdate();
            if (_tree.Nodes.Count > 0) _tree.Nodes[0].EnsureVisible();
            ShowHex(p.Data);
        }

        private static TreeNode ToTree(Node n)
        {
            var t = new TreeNode(n.Text) { Tag = n };
            foreach (var c in n.Children) t.Nodes.Add(ToTree(c));
            return t;
        }

        // Volcado hexadecimal: "0000  00 11 22 33 44 55 66 77  88 99 aa bb cc dd ee ff  ................"
        private const int HexStart = 6, AsciiStart = 6 + 16 * 3 + 1 + 1, LineLen = AsciiStart + 16 + 1;
        private byte[] _hexData;

        private void ShowHex(byte[] data)
        {
            _hexData = data;
            var sb = new StringBuilder(data.Length * 5);
            for (int off = 0; off < data.Length; off += 16)
            {
                var line = new char[LineLen - 1];
                for (int i = 0; i < line.Length; i++) line[i] = ' ';
                var o = off.ToString("x4");
                for (int i = 0; i < 4; i++) line[i] = o[i];
                for (int j = 0; j < 16; j++)
                {
                    if (off + j >= data.Length) break;
                    var b = data[off + j];
                    var h = b.ToString("x2");
                    var pos = HexPos(j);
                    line[pos] = h[0]; line[pos + 1] = h[1];
                    line[AsciiStart + j] = b >= 0x20 && b < 0x7F ? (char)b : '.';
                }
                sb.Append(line);
                sb.Append('\n');
            }
            _hex.ForeColor = Theme.Fore;
            _hex.Text = sb.ToString();
            _hex.SelectAll();
            _hex.SelectionBackColor = _hex.BackColor;
            _hex.Select(0, 0);
        }

        private static int HexPos(int j) => HexStart + j * 3 + (j >= 8 ? 1 : 0);

        private void HighlightNode(Node n)
        {
            if (_hexData == null) return;
            _hex.SuspendLayout();
            _hex.SelectAll();
            _hex.SelectionBackColor = _hex.BackColor;
            if (n != null && n.Length > 0 && n.Start < _hexData.Length)
            {
                var color = Theme.IsDark ? Color.FromArgb(40, 90, 150) : Color.FromArgb(180, 210, 255);
                int a = n.Start, b = Math.Min(_hexData.Length, n.Start + n.Length);
                for (int line = a / 16; line * 16 < b; line++)
                {
                    int s = Math.Max(a, line * 16) - line * 16;
                    int e = Math.Min(b, line * 16 + 16) - line * 16; // exclusivo
                    var baseIdx = line * LineLen;
                    _hex.Select(baseIdx + HexPos(s), HexPos(e - 1) + 2 - HexPos(s));
                    _hex.SelectionBackColor = color;
                    _hex.Select(baseIdx + AsciiStart + s, e - s);
                    _hex.SelectionBackColor = color;
                }
                _hex.Select((a / 16) * LineLen, 0);
                _hex.ScrollToCaret();
            }
            else _hex.Select(0, 0);
            _hex.ResumeLayout();
        }

        private ContextMenuStrip BuildMenu()
        {
            var m = new ContextMenuStrip();
            m.Items.Add("Filtrar por esta conversación", null, (s, e) =>
            {
                var p = SelectedPacket; if (p == null) return;
                SetFilter($"ip.addr == {p.Src} and ip.addr == {p.Dst}");
            });
            m.Items.Add("Filtrar por origen", null, (s, e) => { var p = SelectedPacket; if (p != null) SetFilter(AddrFilter(p.Src, "src")); });
            m.Items.Add("Filtrar por destino", null, (s, e) => { var p = SelectedPacket; if (p != null) SetFilter(AddrFilter(p.Dst, "dst")); });
            m.Items.Add("Filtrar por protocolo", null, (s, e) => { var p = SelectedPacket; if (p != null) SetFilter(p.Proto.ToLowerInvariant()); });
            m.Items.Add("Excluir este protocolo", null, (s, e) =>
            {
                var p = SelectedPacket; if (p == null) return;
                var cur = _filter.Text.Trim();
                SetFilter((cur.Length > 0 ? "(" + cur + ") and " : "") + "!" + p.Proto.ToLowerInvariant());
            });
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("Seguir flujo TCP", null, (s, e) => FollowStream());
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("Copiar resumen", null, (s, e) =>
            {
                var p = SelectedPacket; if (p == null) return;
                try { Clipboard.SetText($"{p.No}\t{p.Src}\t{p.Dst}\t{p.Proto}\t{p.OrigLen}\t{p.Info}"); } catch { }
            });
            m.Items.Add("Copiar detalle", null, (s, e) =>
            {
                var sb = new StringBuilder();
                void W(TreeNodeCollection nodes, int depth) { foreach (TreeNode n in nodes) { sb.AppendLine(new string(' ', depth * 3) + n.Text); W(n.Nodes, depth + 1); } }
                W(_tree.Nodes, 0);
                try { if (sb.Length > 0) Clipboard.SetText(sb.ToString()); } catch { }
            });
            m.Items.Add("Copiar bytes (hex)", null, (s, e) =>
            {
                var p = SelectedPacket; if (p == null) return;
                try { Clipboard.SetText(BitConverter.ToString(p.Data).Replace("-", " ")); } catch { }
            });
            return m;
        }

        private static string AddrFilter(string addr, string dir)
        {
            if (addr == "Difusión") return "eth." + dir + " == ff:ff:ff:ff:ff:ff";
            return (addr.Length == 17 && addr.Count(c => c == ':') == 5 ? "eth." : "ip.") + dir + " == " + addr;
        }

        // ---------------- filtro ----------------

        private void SetFilter(string text)
        {
            _filter.Text = text;
            ApplyFilter();
        }

        private void ValidateFilterBox()
        {
            var t = _filter.Text.Trim();
            if (t.Length == 0) { _filter.BackColor = Theme.Back; return; }
            try { DisplayFilter.Parse(t); _filter.BackColor = Theme.IsDark ? Color.FromArgb(30, 70, 45) : Color.FromArgb(215, 250, 215); }
            catch { _filter.BackColor = Theme.IsDark ? Color.FromArgb(90, 35, 35) : Color.FromArgb(255, 215, 215); }
        }

        private void ApplyFilter()
        {
            var t = _filter.Text.Trim();
            DisplayFilter f = null;
            if (t.Length > 0)
            {
                try { f = DisplayFilter.Parse(t); }
                catch (FormatException ex)
                {
                    MessageBox.Show(this, "Filtro no válido: " + ex.Message, "Filtro de visualización", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return;
                }
            }
            Cursor = Cursors.WaitCursor;
            try
            {
                var keep = SelectedPacket;
                _activeFilter = f;
                _view.Clear();
                for (int i = 0; i < _packets.Count; i++)
                    if (f == null || f.Match(Decoder.Decode(_packets[i], false), _packets[i])) _view.Add(i);
                _list.VirtualListSize = _view.Count;
                _list.SelectedIndices.Clear();
                _list.Invalidate();
                if (keep != null)
                {
                    var idx = _view.FindIndex(i => _packets[i] == keep);
                    if (idx >= 0) { _list.SelectedIndices.Add(idx); _list.EnsureVisible(idx); }
                }
            }
            finally { Cursor = Cursors.Default; }
            UpdateCount();
        }

        // ---------------- ficheros ----------------

        private void OpenFile()
        {
            if (_capturer != null) { MessageBox.Show(this, "Detén la captura antes de abrir un fichero.", "Abrir", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            using (var dlg = new OpenFileDialog { Filter = "Capturas pcap (*.pcap;*.cap;*.dmp)|*.pcap;*.cap;*.dmp|Todos los ficheros (*.*)|*.*" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    Cursor = Cursors.WaitCursor;
                    var list = PcapFile.Load(dlg.FileName);
                    if (list.Count > MaxPackets) list = list.Take(MaxPackets).ToList();
                    while (_queue.TryDequeue(out _)) { }
                    _packets.Clear(); _view.Clear(); _bytes = 0;
                    _tree.Nodes.Clear(); _hex.Clear(); _selected = null;
                    foreach (var p in list)
                    {
                        p.ApplySummary(Decoder.Decode(p, false));
                        _bytes += p.OrigLen;
                        _packets.Add(p);
                    }
                    _nextNo = list.Count + 1;
                    _first = list.Count > 0 ? list[0].Time : DateTime.MinValue;
                    ApplyFilter();
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, ex.Message, "No se pudo abrir", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                finally { Cursor = Cursors.Default; }
            }
        }

        private void SaveFile()
        {
            if (_packets.Count == 0) { MessageBox.Show(this, "No hay paquetes que guardar.", "Guardar", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            var onlyShown = _view.Count != _packets.Count &&
                MessageBox.Show(this, "¿Guardar solo los " + _view.Count.ToString("N0") + " paquetes mostrados por el filtro?\n(No = guardar todos)",
                    "Guardar", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
            using (var dlg = new SaveFileDialog { Filter = "Captura pcap (*.pcap)|*.pcap", FileName = "captura-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".pcap" })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    var list = onlyShown ? _view.Select(i => _packets[i]).ToList() : _packets.ToList();
                    PcapFile.Save(dlg.FileName, list);
                }
                catch (Exception ex) { MessageBox.Show(this, ex.Message, "No se pudo guardar", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
            }
        }

        // ---------------- seguir flujo TCP ----------------

        private void FollowStream()
        {
            var p = SelectedPacket;
            var d = p == null ? null : Decoder.Decode(p, false);
            if (d == null || !d.IsTcp) { MessageBox.Show(this, "Selecciona primero un paquete TCP.", "Seguir flujo TCP", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            string a = d.TcpSrc, b = d.TcpDst;
            var chunks = new List<(bool fromA, byte[] data)>();
            var seen = new HashSet<string>();
            int count = 0;
            string client = null;
            foreach (var q in _packets)
            {
                var x = Decoder.Decode(q, false);
                if (!x.IsTcp) continue;
                bool ab = x.TcpSrc == a && x.TcpDst == b, ba = x.TcpSrc == b && x.TcpDst == a;
                if (!ab && !ba) continue;
                count++;
                if (client == null && x.Fields.TryGetValue("tcp.flags.syn", out var syn) && syn[0] == "1" && x.Fields["tcp.flags.ack"][0] == "0") client = x.TcpSrc;
                if (x.PayloadLength <= 0) continue;
                var key = (ab ? "a" : "b") + x.TcpSeq + ":" + x.PayloadLength;
                if (!seen.Add(key)) continue; // retransmisión
                var len = Math.Min(x.PayloadLength, q.Data.Length - x.PayloadOffset);
                if (len <= 0) continue;
                var buf = new byte[len];
                Buffer.BlockCopy(q.Data, x.PayloadOffset, buf, 0, len);
                chunks.Add((ab, buf));
            }
            if (client == null) client = a;
            var filter = $"ip.addr == {Host(a)} and ip.addr == {Host(b)} and tcp.port == {Port(a)} and tcp.port == {Port(b)}";
            using (var dlg = new StreamDialog(a, b, client, chunks, count))
            {
                if (dlg.ShowDialog(this) == DialogResult.Retry) SetFilter(filter);
            }
        }

        private static string Host(string ep) { var i = ep.LastIndexOf(':'); return ep.Substring(0, i).Trim('[', ']'); }
        private static string Port(string ep) => ep.Substring(ep.LastIndexOf(':') + 1);

        // ---------------- resumen ----------------

        private void ShowSummary()
        {
            var src = _view.Select(i => _packets[i]).ToList();
            if (src.Count == 0) { MessageBox.Show(this, "No hay paquetes.", "Resumen", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            long total = src.Sum(p => (long)p.OrigLen);
            var dur = (src[src.Count - 1].Time - src[0].Time).TotalSeconds;
            var sb = new StringBuilder();
            sb.AppendLine($"Paquetes: {src.Count:N0}   Bytes: {NetInfo.FormatBytes(total)}   Duración: {dur:0.0} s" +
                          (dur > 0 ? $"   Media: {NetInfo.FormatBits(total * 8 / dur)} · {src.Count / dur:0} paq/s" : ""));
            if (_view.Count != _packets.Count) sb.AppendLine("(solo los paquetes mostrados por el filtro actual)");
            sb.AppendLine();
            sb.AppendLine("PROTOCOLOS");
            foreach (var g in src.GroupBy(p => p.Proto).OrderByDescending(g => g.Count()).Take(25))
                sb.AppendLine($"  {g.Key,-14} {g.Count(),9:N0} paq  {100.0 * g.Count() / src.Count,6:0.0}%   {NetInfo.FormatBytes(g.Sum(p => (long)p.OrigLen)),10}");
            sb.AppendLine();
            sb.AppendLine("EQUIPOS CON MÁS TRÁFICO");
            var hosts = new Dictionary<string, long>();
            foreach (var p in src)
            {
                hosts[p.Src] = (hosts.TryGetValue(p.Src, out var v1) ? v1 : 0) + p.OrigLen;
                hosts[p.Dst] = (hosts.TryGetValue(p.Dst, out var v2) ? v2 : 0) + p.OrigLen;
            }
            foreach (var h in hosts.Where(h => h.Key.Length > 0).OrderByDescending(h => h.Value).Take(15))
                sb.AppendLine($"  {h.Key,-40} {NetInfo.FormatBytes(h.Value),10}  {100.0 * h.Value / total,6:0.0}%");
            sb.AppendLine();
            sb.AppendLine("CONVERSACIONES PRINCIPALES");
            foreach (var c in src.GroupBy(p => string.CompareOrdinal(p.Src, p.Dst) < 0 ? p.Src + "  ↔  " + p.Dst : p.Dst + "  ↔  " + p.Src)
                         .Select(g => new { g.Key, Bytes = g.Sum(p => (long)p.OrigLen), N = g.Count() }).OrderByDescending(x => x.Bytes).Take(15))
                sb.AppendLine($"  {c.Key,-70} {c.N,8:N0} paq {NetInfo.FormatBytes(c.Bytes),10}");
            using (var f = new TextDialog("Resumen de la captura", sb.ToString()))
                f.ShowDialog(this);
        }
    }

    /// <summary>Ventana de texto de solo lectura (resumen, resultados…).</summary>
    public sealed class TextDialog : Form
    {
        public TextDialog(string title, string text)
        {
            Text = title;
            Icon = Theme.AppIcon;
            Font = Theme.Normal;
            Size = Theme.Sz(900, 620);
            StartPosition = FormStartPosition.CenterParent;
            var box = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Font = Theme.Mono, Dock = DockStyle.Fill, Text = text.Replace("\n", "\r\n") };
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, FlowDirection = FlowDirection.RightToLeft, Padding = Theme.Pad(6) };
            var close = Theme.Btn("Cerrar");
            close.Click += (s, e) => Close();
            var copy = Theme.Btn("Copiar");
            copy.Click += (s, e) => { try { Clipboard.SetText(box.Text); } catch { } };
            var save = Theme.Btn("Guardar…");
            save.Click += (s, e) => Theme.SaveText(this, "resumen.txt", "Texto (*.txt)|*.txt", box.Text);
            bar.Controls.AddRange(new Control[] { close, copy, save });
            Controls.Add(box);
            Controls.Add(bar);
            CancelButton = close;
            Theme.Apply(this);
        }
    }

    /// <summary>Contenido de una conversación TCP: cliente en rojo, servidor en azul (como Wireshark).</summary>
    public sealed class StreamDialog : Form
    {
        public StreamDialog(string a, string b, string client, List<(bool fromA, byte[] data)> chunks, int packets)
        {
            Text = "Seguir flujo TCP: " + a + "  ↔  " + b;
            Icon = Theme.AppIcon;
            Font = Theme.Normal;
            Size = Theme.Sz(950, 680);
            StartPosition = FormStartPosition.CenterParent;
            var rtb = new RichTextBox { Dock = DockStyle.Fill, ReadOnly = true, Font = Theme.Mono, WordWrap = true, DetectUrls = false, BorderStyle = BorderStyle.None };
            var clientColor = Theme.IsDark ? Color.FromArgb(255, 130, 130) : Color.FromArgb(160, 0, 0);
            var serverColor = Theme.IsDark ? Color.FromArgb(130, 180, 255) : Color.FromArgb(0, 0, 160);
            long bytesA = 0, bytesB = 0;
            var aIsClient = client == a;
            rtb.SuspendLayout();
            foreach (var c in chunks.Take(5000))
            {
                var fromClient = c.fromA == aIsClient;
                if (c.fromA) bytesA += c.data.Length; else bytesB += c.data.Length;
                var sb = new StringBuilder(c.data.Length);
                foreach (var ch in c.data)
                    sb.Append(ch == 10 || ch == 13 || ch == 9 || (ch >= 0x20 && ch < 0x7F) ? (char)ch : '.');
                rtb.SelectionStart = rtb.TextLength;
                rtb.SelectionColor = fromClient ? clientColor : serverColor;
                rtb.AppendText(sb.ToString().Replace("\r\n", "\n"));
                if (!sb.ToString().EndsWith("\n")) rtb.AppendText("\n");
            }
            if (chunks.Count == 0) rtb.Text = "Esta conversación no tiene datos (solo control: SYN/ACK/FIN).";
            rtb.ResumeLayout();
            var info = new Label
            {
                Dock = DockStyle.Top, AutoSize = false, Height = Theme.Normal.Height * 2 + Theme.S(8), Padding = Theme.Pad(8, 4, 8, 0),
                Text = $"{packets} paquetes · Cliente {client} (rojo) · Servidor {(aIsClient ? b : a)} (azul)\n" +
                       $"{a} → {b}: {NetInfo.FormatBytes(bytesA)}   ·   {b} → {a}: {NetInfo.FormatBytes(bytesB)}   (si el tráfico va cifrado, como en HTTPS, solo se verán caracteres sueltos)"
            };
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, FlowDirection = FlowDirection.RightToLeft, Padding = Theme.Pad(6) };
            var close = Theme.Btn("Cerrar");
            close.Click += (s, e) => Close();
            var filter = Theme.Btn("Filtrar este flujo", 130);
            filter.Click += (s, e) => { DialogResult = DialogResult.Retry; Close(); };
            var save = Theme.Btn("Guardar…");
            save.Click += (s, e) => Theme.SaveText(this, "flujo-tcp.txt", "Texto (*.txt)|*.txt", rtb.Text);
            bar.Controls.AddRange(new Control[] { close, filter, save });
            Controls.Add(rtb);
            Controls.Add(info);
            Controls.Add(bar);
            CancelButton = close;
            Theme.Apply(this);
        }
    }
}
