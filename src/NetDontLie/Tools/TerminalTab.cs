using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO.Ports;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using NetDontLie.Term;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>Visor de conexiones SSH, Telnet y puerto serie con sesiones guardadas y detección de puertos COM.</summary>
    public sealed class TerminalTab : UserControl
    {
        private readonly ComboBox _qProto = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox _qHost = new TextBox();
        private readonly ListView _saved = Theme.List(("Nombre", 130), ("Destino", 150));
        private readonly ListView _coms = Theme.List(("Puerto", 60), ("Dispositivo", 220));
        private readonly Label _comStatus = new Label();
        private readonly ThemedTabControl _tabs = new ThemedTabControl();
        private readonly Label _empty = new Label();
        private readonly Timer _comTimer = new Timer { Interval = 2000 };
        private List<Profile> _profiles = new List<Profile>();
        private string _lastComKey;
        private Dictionary<string, string> _comDesc = new Dictionary<string, string>();
        private bool _comBusy;

        public TerminalTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;

            // ---------- panel izquierdo ----------
            var left = new TableLayoutPanel { Dock = DockStyle.Left, Width = Theme.S(340), ColumnCount = 1, RowCount = 3, Padding = Theme.Pad(6) };
            left.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); // nada puede ensanchar la columna más que el panel
            left.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            left.RowStyles.Add(new RowStyle(SizeType.Percent, 55));
            left.RowStyles.Add(new RowStyle(SizeType.Percent, 45));

            var quick = new GroupBox { Text = "Conexión rápida", Dock = DockStyle.Fill, AutoSize = true, Padding = Theme.Pad(6) };
            var qf = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 3 };
            qf.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            qf.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            qf.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            _qProto.Items.AddRange(new object[] { "SSH", "Telnet" });
            _qProto.SelectedIndex = 0;
            _qProto.Width = Theme.S(72);
            _qProto.Margin = Theme.Pad(0, 3, 4, 3);
            _qHost.Dock = DockStyle.Fill;
            _qHost.Margin = Theme.Pad(0, 4, 4, 3);
            var qGo = Theme.Btn("Conectar", 70);
            qf.Controls.Add(_qProto, 0, 0);
            qf.Controls.Add(_qHost, 1, 0);
            qf.Controls.Add(qGo, 2, 0);
            var qHint = Theme.Label("usuario@equipo:puerto (el puerto es opcional)", Theme.Small);
            qHint.Tag = "semantic"; qHint.ForeColor = Theme.Muted;
            qHint.AutoEllipsis = true;
            qf.Controls.Add(qHint, 0, 1);
            qf.SetColumnSpan(qHint, 3);
            quick.Controls.Add(qf);
            left.Controls.Add(quick, 0, 0);

            var savedBox = new GroupBox { Text = "Sesiones guardadas", Dock = DockStyle.Fill, Padding = Theme.Pad(6) };
            var sb = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = true };
            var sConnect = Theme.Btn("Conectar", 70);
            var sNew = Theme.Btn("Nueva…", 60);
            var sEdit = Theme.Btn("Editar…", 60);
            var sMore = Theme.Btn("Más ▾", 60);
            sb.Controls.AddRange(new Control[] { sConnect, sNew, sEdit, sMore });
            var moreMenu = new ContextMenuStrip();
            moreMenu.Items.Add("Duplicar", null, (s, e) => { var p = SelectedProfile; if (p != null) { var c = p.Clone(); c.Name += " (copia)"; NewProfile(c); } });
            moreMenu.Items.Add("Borrar", null, (s, e) => DeleteProfile());
            moreMenu.Items.Add(new ToolStripSeparator());
            moreMenu.Items.Add("Importar sesiones de PuTTY", null, (s, e) => ImportPutty());
            sMore.Click += (s, e) => { Theme.Apply(moreMenu); moreMenu.Show(sMore, new Point(0, sMore.Height)); };
            var listMenu = new ContextMenuStrip();
            listMenu.Items.Add("Conectar", null, (s, e) => { var p = SelectedProfile; if (p != null) Open(p); });
            listMenu.Items.Add("Editar…", null, (s, e) => EditProfile());
            listMenu.Items.Add("Duplicar", null, (s, e) => { var p = SelectedProfile; if (p != null) { var c = p.Clone(); c.Name += " (copia)"; NewProfile(c); } });
            listMenu.Items.Add("Borrar", null, (s, e) => DeleteProfile());
            listMenu.Items.Add(new ToolStripSeparator());
            listMenu.Items.Add("Nueva sesión…", null, (s, e) => NewProfile(new Profile()));
            listMenu.Items.Add("Importar sesiones de PuTTY", null, (s, e) => ImportPutty());
            listMenu.Opening += (s, e) => { for (int i = 0; i < 4; i++) listMenu.Items[i].Enabled = SelectedProfile != null; };
            _saved.ContextMenuStrip = listMenu;
            FitColumns(_saved, 0.45);
            FitColumns(_coms, 0);
            savedBox.Controls.Add(_saved);
            savedBox.Controls.Add(sb);
            left.Controls.Add(savedBox, 0, 1);

            var comBox = new GroupBox { Text = "Puertos COM detectados", Dock = DockStyle.Fill, Padding = Theme.Pad(6) };
            var cb = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, WrapContents = true };
            var cConnect = Theme.Btn("Conectar…", 80);
            var cDevmgr = Theme.Btn("Admin. de dispositivos", 150);
            new ToolTip().SetToolTip(cDevmgr, "Abrir el Administrador de dispositivos de Windows");
            cb.Controls.AddRange(new Control[] { cConnect, cDevmgr });
            _comStatus.Dock = DockStyle.Bottom;
            _comStatus.AutoSize = false;
            _comStatus.Height = Theme.Small.Height * 2 + Theme.S(4);
            _comStatus.Font = Theme.Small;
            _comStatus.Tag = "semantic";
            _comStatus.ForeColor = Theme.Muted;
            _comStatus.Text = "Buscando puertos…";
            comBox.Controls.Add(_coms);
            comBox.Controls.Add(_comStatus);
            comBox.Controls.Add(cb);
            left.Controls.Add(comBox, 0, 2);

            // ---------- derecha: sesiones abiertas ----------
            var right = new Panel { Dock = DockStyle.Fill };
            _tabs.Dock = DockStyle.Fill;
            _tabs.Visible = false;
            _tabs.MouseUp += (s, e) =>
            {
                if (e.Button != MouseButtons.Middle) return;
                for (int i = 0; i < _tabs.TabCount; i++)
                    if (_tabs.GetTabRect(i).Contains(e.Location)) { CloseSession(_tabs.TabPages[i] as SessionPage); break; }
            };
            _empty.Dock = DockStyle.Fill;
            _empty.TextAlign = ContentAlignment.MiddleCenter;
            _empty.Tag = "semantic";
            _empty.ForeColor = Theme.Muted;
            _empty.Text = "Abre una conexión SSH, Telnet o serie desde el panel de la izquierda.\n\n" +
                          "Cada conexión se abre en su propia pestaña. Seleccionar texto lo copia; clic derecho pega.\n" +
                          "Mayús+RePág/AvPág o la rueda del ratón recorren el historial. Clic con la rueda en una pestaña la cierra.";
            right.Controls.Add(_tabs);
            right.Controls.Add(_empty);

            Controls.Add(right);
            Controls.Add(new Splitter { Dock = DockStyle.Left, Width = Theme.S(4) });
            Controls.Add(left);

            // ---------- eventos ----------
            qGo.Click += (s, e) => QuickConnect();
            _qHost.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; QuickConnect(); } };
            sConnect.Click += (s, e) => { var p = SelectedProfile; if (p != null) Open(p); };
            _saved.DoubleClick += (s, e) => { var p = SelectedProfile; if (p != null) Open(p); };
            sNew.Click += (s, e) => NewProfile(new Profile());
            sEdit.Click += (s, e) => EditProfile();
            _saved.KeyDown += (s, e) => { if (e.KeyCode == Keys.Delete) DeleteProfile(); else if (e.KeyCode == Keys.Enter) { var p = SelectedProfile; if (p != null) Open(p); } };
            cConnect.Click += (s, e) => ConnectCom();
            _coms.DoubleClick += (s, e) => ConnectCom();
            var comMenu = new ContextMenuStrip();
            foreach (var v in ProfileDialog.Vendors)
            {
                if (v.baud == 0) continue;
                var vendor = v;
                comMenu.Items.Add($"Conectar como {vendor.shortName} ({vendor.baud})", null, (s, e) => ConnectComAs(vendor.shortName, vendor.baud));
            }
            comMenu.Items.Add(new ToolStripSeparator());
            comMenu.Items.Add("Otra velocidad / configuración…", null, (s, e) => ConnectCom());
            comMenu.Opening += (s, e) => e.Cancel = _coms.SelectedItems.Count == 0;
            _coms.ContextMenuStrip = comMenu;
            cDevmgr.Click += (s, e) => OpenDeviceManager(this);
            _comTimer.Tick += (s, e) => RefreshComs(false);

            LoadProfiles();
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            RefreshComs(true);
            _comTimer.Start();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _comTimer.Dispose();
                foreach (var p in _tabs.TabPages.OfType<SessionPage>().ToList()) p.Shutdown();
            }
            base.Dispose(disposing);
        }

        /// <summary>Ajusta las columnas al ancho de la lista: la primera a una fracción (o fija si 0) y la última rellena.</summary>
        private static void FitColumns(ListView lv, double firstFraction)
        {
            void Fit()
            {
                if (lv.Columns.Count < 2) return;
                var w = lv.ClientSize.Width - 2;
                if (w <= 0) return;
                var first = firstFraction > 0 ? (int)(w * firstFraction) : Theme.S(64);
                lv.Columns[0].Width = first;
                lv.Columns[1].Width = Math.Max(Theme.S(60), w - first);
            }
            lv.Resize += (s, e) => Fit();
            lv.HandleCreated += (s, e) => Fit();
        }

        public static void OpenDeviceManager(IWin32Window owner)
        {
            try { Process.Start(new ProcessStartInfo("devmgmt.msc") { UseShellExecute = true }); }
            catch (Exception ex) { MessageBox.Show(owner, "No se pudo abrir el Administrador de dispositivos: " + ex.Message, "Administrador de dispositivos", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }

        // ---------------- sesiones guardadas ----------------

        private Profile SelectedProfile => _saved.SelectedItems.Count == 0 ? null : _saved.SelectedItems[0].Tag as Profile;

        private void LoadProfiles()
        {
            _profiles = ProfileStore.Load();
            FillProfiles(null);
        }

        private void FillProfiles(Profile select)
        {
            _saved.BeginUpdate();
            _saved.Items.Clear();
            foreach (var p in _profiles.OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase))
            {
                var it = new ListViewItem(new[] { p.Name, p.Describe() }) { Tag = p };
                _saved.Items.Add(it);
                if (p == select) { it.Selected = true; it.EnsureVisible(); }
            }
            _saved.EndUpdate();
        }

        private void SaveProfiles()
        {
            try { ProfileStore.Save(_profiles); }
            catch (Exception ex) { MessageBox.Show(this, "No se pudieron guardar las sesiones: " + ex.Message, "Sesiones", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }

        private void NewProfile(Profile p)
        {
            using (var d = new ProfileDialog(p, ProfileDialog.Mode.Save, ComList()))
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                _profiles.Add(d.Result);
                SaveProfiles();
                FillProfiles(d.Result);
            }
        }

        private void EditProfile()
        {
            var p = SelectedProfile;
            if (p == null) return;
            using (var d = new ProfileDialog(p.Clone(), ProfileDialog.Mode.Save, ComList()))
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                _profiles[_profiles.IndexOf(p)] = d.Result;
                SaveProfiles();
                FillProfiles(d.Result);
            }
        }

        private void DeleteProfile()
        {
            var p = SelectedProfile;
            if (p == null) return;
            if (MessageBox.Show(this, "¿Borrar la sesión «" + p.Name + "»?", "Borrar sesión", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            _profiles.Remove(p);
            SaveProfiles();
            FillProfiles(null);
        }

        private void ImportPutty()
        {
            List<Profile> found;
            try { found = ProfileStore.ImportPutty(); }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "Importar de PuTTY", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            var nuevos = found.Where(f => !_profiles.Any(p => p.Name == f.Name)).ToList();
            if (nuevos.Count == 0)
            {
                MessageBox.Show(this, found.Count == 0 ? "No hay sesiones de PuTTY guardadas en este equipo." : "Las sesiones de PuTTY ya estaban importadas.",
                    "Importar de PuTTY", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            _profiles.AddRange(nuevos);
            SaveProfiles();
            FillProfiles(null);
            MessageBox.Show(this, "Importadas " + nuevos.Count + " sesiones de PuTTY (las contraseñas no se importan porque PuTTY no las guarda).",
                "Importar de PuTTY", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void QuickConnect()
        {
            var t = _qHost.Text.Trim();
            if (t.Length == 0) { _qHost.Focus(); return; }
            var ssh = _qProto.SelectedIndex == 0;
            var p = new Profile { Protocol = ssh ? Proto.SSH : Proto.Telnet, Port = ssh ? 22 : 23 };
            var at = t.LastIndexOf('@');
            if (at > 0) { p.User = t.Substring(0, at); t = t.Substring(at + 1); }
            if (t.StartsWith("["))
            {
                var end = t.IndexOf(']');
                if (end > 0) { if (t.Length > end + 2 && t[end + 1] == ':' && int.TryParse(t.Substring(end + 2), out var pp)) p.Port = pp; t = t.Substring(1, end - 1); }
            }
            else if (t.Count(ch => ch == ':') == 1)
            {
                var i = t.IndexOf(':');
                if (int.TryParse(t.Substring(i + 1), out var pp)) p.Port = pp;
                t = t.Substring(0, i);
            }
            p.Host = t;
            p.Name = p.Describe();
            Open(p);
        }

        // ---------------- puertos COM ----------------

        private List<(string port, string desc)> ComList() =>
            ComPorts.Names().Select(n => (n, _comDesc.TryGetValue(n, out var d) ? d : "")).ToList();

        private async void RefreshComs(bool force)
        {
            if (_comBusy) return;
            var names = ComPorts.Names();
            var key = string.Join(",", names);
            if (!force && key == _lastComKey) return;
            _comBusy = true;
            try
            {
                var previous = _lastComKey == null ? null : new HashSet<string>(_lastComKey.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries));
                _lastComKey = key;
                _comDesc = await Task.Run(() => ComPorts.Descriptions());
                var sel = _coms.SelectedItems.Count > 0 ? _coms.SelectedItems[0].Text : null;
                var added = previous == null ? new List<string>() : names.Where(n => !previous.Contains(n)).ToList();
                var removed = previous == null ? new List<string>() : previous.Where(n => !names.Contains(n)).ToList();
                _coms.BeginUpdate();
                _coms.Items.Clear();
                foreach (var n in names)
                {
                    var it = new ListViewItem(new[] { n, _comDesc.TryGetValue(n, out var d) ? d : "(sin descripción)" });
                    if (added.Contains(n)) { it.Font = Theme.Bold; it.ForeColor = Theme.OkText; }
                    _coms.Items.Add(it);
                    if (n == sel || added.Contains(n)) it.Selected = true;
                }
                _coms.EndUpdate();
                if (added.Count > 0)
                    SetComStatus("Nuevo puerto detectado: " + string.Join(", ", added.Select(a => a + (_comDesc.TryGetValue(a, out var d) ? " · " + d : ""))), Theme.OkText);
                else if (removed.Count > 0)
                    SetComStatus("Puerto desconectado: " + string.Join(", ", removed), Theme.WarnText);
                else
                    SetComStatus(names.Length == 0 ? "No hay puertos COM. Conecta el cable USB‑serie: aparecerá aquí automáticamente."
                                                   : names.Length + " puerto(s). La lista se actualiza sola al conectar o quitar adaptadores.", Theme.Muted);
            }
            finally { _comBusy = false; }
        }

        private void SetComStatus(string text, Color color)
        {
            _comStatus.Text = text;
            _comStatus.ForeColor = color;
        }

        private void ConnectCom()
        {
            var port = _coms.SelectedItems.Count > 0 ? _coms.SelectedItems[0].Text : ComPorts.Names().FirstOrDefault();
            if (port == null)
            {
                MessageBox.Show(this, "No se ha detectado ningún puerto COM. Conecta el adaptador USB‑serie o revisa el Administrador de dispositivos (¿falta el controlador?).",
                    "Puerto serie", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var p = _profiles.FirstOrDefault(x => x.Protocol == Proto.Serial && x.ComPort == port)?.Clone()
                    ?? new Profile { Protocol = Proto.Serial, ComPort = port, Name = port };
            using (var d = new ProfileDialog(p, ProfileDialog.Mode.Connect, ComList()))
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                if (d.SaveToo)
                {
                    _profiles.RemoveAll(x => x.Name == d.Result.Name);
                    _profiles.Add(d.Result.Clone());
                    SaveProfiles();
                    FillProfiles(null);
                }
                Open(d.Result);
            }
        }

        /// <summary>Conecta al puerto seleccionado directamente con la velocidad del fabricante (8N1, sin control de flujo).</summary>
        private void ConnectComAs(string vendor, int baud)
        {
            if (_coms.SelectedItems.Count == 0) return;
            var port = _coms.SelectedItems[0].Text;
            Open(new Profile { Protocol = Proto.Serial, ComPort = port, Baud = baud, Name = $"{port} · {vendor} {baud}" });
        }

        // ---------------- pestañas de sesión ----------------

        /// <summary>Abre una conexión SSH o Telnet (desde otras pestañas, p. ej. el escáner).</summary>
        public void OpenQuick(bool ssh, string host, int port)
        {
            var p = new Profile { Protocol = ssh ? Proto.SSH : Proto.Telnet, Host = host, Port = port > 0 ? port : (ssh ? 22 : 23) };
            p.Name = p.Describe();
            Open(p);
        }

        private void Open(Profile p)
        {
            if (p.Protocol != Proto.Serial && string.IsNullOrWhiteSpace(p.Host))
            {
                MessageBox.Show(this, "La sesión no tiene equipo de destino.", "Conectar", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            var page = new SessionPage(p.Clone());
            page.CloseRequested += () => CloseSession(page);
            _tabs.TabPages.Add(page);
            Theme.Apply(page);
            _tabs.SelectedTab = page;
            _tabs.Visible = true;
            _empty.Visible = false;
            page.Start();
        }

        private void CloseSession(SessionPage page)
        {
            if (page == null) return;
            if (page.IsConnected && MessageBox.Show(this, "¿Cerrar la conexión «" + page.Text + "»?", "Cerrar", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            page.Shutdown();
            _tabs.TabPages.Remove(page);
            page.Dispose();
            if (_tabs.TabCount == 0) { _tabs.Visible = false; _empty.Visible = true; }
        }
    }

    /// <summary>Pestaña de una conexión: barra de acciones + terminal.</summary>
    public sealed class SessionPage : TabPage, IPrompter
    {
        public event Action CloseRequested;
        private readonly Profile _p;
        private readonly TerminalControl _term = new TerminalControl { Dock = DockStyle.Fill };
        private readonly ToolStripLabel _status = new ToolStripLabel();
        private ToolStripButton _reconnect;
        private ITermSession _session;
        public bool IsConnected => _session?.Connected == true;

        public SessionPage(Profile p)
        {
            _p = p;
            Text = p.Name.Length > 0 ? p.Name : p.Describe();
            // Barra de herramientas: si no cabe, lo que sobra va al desplegable «»» en vez de cortarse
            var bar = new ToolStrip { Dock = DockStyle.Top, GripStyle = ToolStripGripStyle.Hidden, Font = Theme.Normal, Padding = Theme.Pad(4, 2, 4, 2), CanOverflow = true };
            _status.Font = Theme.Bold;
            _status.Tag = "semantic";
            _status.Overflow = ToolStripItemOverflow.Never;
            _status.Margin = Theme.Pad(2, 1, 10, 2);
            ToolStripButton B(string text, string tip, EventHandler click)
            {
                var b2 = new ToolStripButton(text) { DisplayStyle = ToolStripItemDisplayStyle.Text, ToolTipText = tip, Margin = Theme.Pad(1, 1, 1, 2) };
                b2.Click += click;
                return b2;
            }
            _reconnect = B("Reconectar", "Cerrar y volver a abrir la conexión", (s, e) => { Shutdown(); Start(); });
            bar.Items.Add(_status);
            bar.Items.Add(new ToolStripSeparator());
            bar.Items.Add(_reconnect);
            bar.Items.Add(B("Copiar todo", "Copiar todo el texto de la terminal (historial incluido)", (s, e) => { try { Clipboard.SetText(_term.AllText()); } catch { } _term.Focus(); }));
            bar.Items.Add(B("Pegar", "Pegar el portapapeles (también con clic derecho)", (s, e) => { _term.PasteClipboard(); _term.Focus(); }));
            bar.Items.Add(B("Limpiar", "Borrar la pantalla y el historial", (s, e) => { _term.ClearAll(); _term.Focus(); }));
            bar.Items.Add(B("Guardar registro…", "Guardar todo el texto en un fichero .log",
                (s, e) => Theme.SaveText(FindForm(), SafeName(Text) + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log", "Registro (*.log;*.txt)|*.log;*.txt", _term.AllText())));
            if (p.Protocol != Proto.SSH)
                bar.Items.Add(B("Enviar Break", "Señal BREAK (p. ej. para entrar en ROMMON de Cisco)", (s, e) => { Task.Run(() => _session?.SendBreak()); _term.Focus(); }));
            var close = B("Cerrar", "Cerrar esta conexión", (s, e) => CloseRequested?.Invoke());
            close.Alignment = ToolStripItemAlignment.Right;
            close.Overflow = ToolStripItemOverflow.Never;
            bar.Items.Add(close);
            Controls.Add(_term);
            Controls.Add(bar);

            _term.LocalEcho = p.LocalEcho;
            _term.EnterSequence = p.Protocol == Proto.Telnet ? new byte[] { 13, 10 } : p.EnterBytes;
            _term.Output += b => _session?.Send(b);
            _term.SizeChanged2 += (c, r) => _session?.Resize(c, r);
            _term.TitleChanged += t => BeginInvoke((Action)(() => ToolTipText = t));
        }

        private static string SafeName(string s) => string.Concat(s.Select(c => System.IO.Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));

        private void SetStatus(string text, Color color)
        {
            if (!IsHandleCreated || IsDisposed) return;
            BeginInvoke((Action)(() => { _status.Text = text; _status.ForeColor = color; }));
        }

        public void Start()
        {
            _session?.Dispose();
            switch (_p.Protocol)
            {
                case Proto.SSH: _session = new SshSession(_p, this, _term.Cols, _term.Rows); break;
                case Proto.Telnet: _session = new TelnetSession(_p, _term.Cols, _term.Rows); break;
                default: _session = new SerialSession(_p); break;
            }
            var s = _session;
            s.Data += b => _term.Feed(b);
            s.Closed += why =>
            {
                _term.WriteLocal("\r\n\x1b[33m[" + why + " Pulsa «Reconectar» para volver a conectar.]\x1b[0m\r\n");
                SetStatus("Desconectado", Theme.Bad);
            };
            _term.WriteLocal("\x1b[36mConectando a " + _p.Describe() + "…\x1b[0m\r\n");
            _status.Text = "Conectando…";
            _status.ForeColor = Theme.WarnText;
            Task.Run(() =>
            {
                try
                {
                    s.Connect();
                    if (s != _session) { s.Dispose(); return; }
                    s.Resize(_term.Cols, _term.Rows);
                    SetStatus("Conectado · " + _p.Describe(), Theme.OkText);
                    if (_p.Protocol == Proto.Serial)
                        _term.WriteLocal("\x1b[36mPuerto abierto. Pulsa Enter si no ves nada (muchos equipos esperan una tecla).\x1b[0m\r\n");
                }
                catch (Exception ex)
                {
                    var msg = ex is AggregateException ae ? ae.InnerException?.Message : ex.Message;
                    _term.WriteLocal("\x1b[31m" + msg + "\x1b[0m\r\n");
                    SetStatus("Sin conexión", Theme.Bad);
                }
            });
            BeginInvokeSafe(() => _term.Focus());
        }

        private void BeginInvokeSafe(Action a)
        {
            if (IsHandleCreated && !IsDisposed) BeginInvoke(a);
            else HandleCreated += (s, e) => a();
        }

        public void Shutdown()
        {
            var s = _session;
            _session = null;
            if (s != null) Task.Run(() => s.Dispose());
        }

        // ---------- IPrompter (se llama desde el hilo de conexión) ----------

        public bool ConfirmHostKey(string host, int port, string keyType, string fingerprint, string previous)
        {
            return (bool)Invoke((Func<bool>)(() =>
            {
                if (previous == null)
                    return MessageBox.Show(FindForm(),
                        $"Primera conexión a {host}:{port}.\n\nHuella del servidor ({keyType}):\n{fingerprint}\n\n" +
                        "Si la reconoces (o es un equipo de tu red), acepta para guardarla. La próxima vez se comprobará automáticamente.\n\n¿Confiar en este servidor?",
                        "Huella del servidor SSH", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
                return MessageBox.Show(FindForm(),
                    $"¡ATENCIÓN! La huella de {host}:{port} HA CAMBIADO.\n\nAntes:  {previous}\nAhora:  {fingerprint}\n\n" +
                    "Puede ser normal (equipo reinstalado o sustituido, firmware nuevo) o un intento de suplantación.\n\n¿Aceptar la nueva huella y conectar?",
                    "Huella del servidor SSH cambiada", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            }));
        }

        public string AskSecret(string title, string prompt)
        {
            return (string)Invoke((Func<string>)(() =>
            {
                using (var d = new InputDialog(title, prompt, title != "Usuario"))
                    return d.ShowDialog(FindForm()) == DialogResult.OK ? d.Value : null;
            }));
        }
    }

    /// <summary>Petición de un dato (usuario, contraseña, frase de paso…).</summary>
    public sealed class InputDialog : Form
    {
        private readonly TextBox _box = new TextBox();
        public string Value => _box.Text;

        public InputDialog(string title, string prompt, bool secret)
        {
            Text = title;
            Icon = Theme.AppIcon;
            Font = Theme.Normal;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            var t = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, Location = new Point(Theme.S(12), Theme.S(12)), Padding = Theme.Pad(0, 0, 12, 12) };
            var l = Theme.Label(prompt);
            l.MaximumSize = new Size(Theme.S(380), 0);
            _box.Width = Theme.S(380);
            _box.UseSystemPasswordChar = secret;
            var buttons = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill };
            var ok = Theme.Btn("Aceptar", 80);
            var cancel = Theme.Btn("Cancelar", 80);
            ok.DialogResult = DialogResult.OK;
            cancel.DialogResult = DialogResult.Cancel;
            buttons.Controls.AddRange(new Control[] { cancel, ok });
            t.Controls.Add(l); t.Controls.Add(_box); t.Controls.Add(buttons);
            Controls.Add(t);
            AcceptButton = ok;
            CancelButton = cancel;
            Theme.Apply(this);
        }
    }

    /// <summary>Alta/edición de una sesión (SSH, Telnet o serie).</summary>
    public sealed class ProfileDialog : Form
    {
        public enum Mode { Save, Connect }
        public Profile Result { get; private set; }
        public bool SaveToo => _saveToo.Checked;

        private readonly Profile _p;
        private readonly TextBox _name = new TextBox();
        private readonly ComboBox _proto = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly TextBox _host = new TextBox(), _user = new TextBox(), _pass = new TextBox { UseSystemPasswordChar = true }, _key = new TextBox();
        private readonly NumericUpDown _port = Theme.Num(1, 65535, 22);
        private readonly CheckBox _savePass = new CheckBox { Text = "Guardar contraseña (cifrada para tu usuario de Windows; si no, se pide al conectar)", AutoSize = true };
        private readonly ComboBox _com = new ComboBox { DropDownStyle = ComboBoxStyle.DropDown };
        private readonly ComboBox _baud = new ComboBox { DropDownStyle = ComboBoxStyle.DropDown };
        private readonly ComboBox _bits = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox _parity = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox _stop = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox _flow = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly ComboBox _enter = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly CheckBox _echo = new CheckBox { Text = "Eco local (mostrar lo que escribo)", AutoSize = true };
        private readonly CheckBox _saveToo = new CheckBox { Text = "Guardar también como sesión", AutoSize = true };
        private readonly TableLayoutPanel _net = new TableLayoutPanel(), _ser = new TableLayoutPanel();

        private static readonly (string label, Parity v)[] Parities = { ("Ninguna", Parity.None), ("Par", Parity.Even), ("Impar", Parity.Odd), ("Marca", Parity.Mark), ("Espacio", Parity.Space) };
        private static readonly (string label, StopBits v)[] Stops = { ("1", StopBits.One), ("1.5", StopBits.OnePointFive), ("2", StopBits.Two) };
        /// <summary>Parámetros de consola por fabricante (todos 8 bits, sin paridad, 1 bit de parada, sin control de flujo).</summary>
        public static readonly (string name, string shortName, int baud)[] Vendors =
        {
            ("Cisco (IOS / IOS-XE / NX-OS)", "Cisco", 9600),
            ("Aruba AOS-CX (switches CX 4100i, 6000, 6100, 6200, 6300, 8xxx)", "Aruba AOS-CX", 115200),
            ("Aruba / HPE ArubaOS-Switch y ProCurve", "Aruba ArubaOS-Switch / ProCurve", 9600),
            ("Aruba controladoras y puntos de acceso", "Aruba controladora / AP", 9600),
            ("Juniper (Junos)", "Juniper", 9600),
            ("Fortinet FortiGate / FortiSwitch", "Fortinet", 9600),
            ("MikroTik RouterOS", "MikroTik", 115200),
            ("Ubiquiti EdgeRouter / EdgeSwitch / UniFi", "Ubiquiti", 115200),
            ("Huawei", "Huawei", 9600),
            ("Personalizado", "Personalizado", 0),
        };

        private readonly ComboBox _vendor = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private bool _applyingVendor;

        private static readonly (string label, Handshake v)[] Flows = { ("Ninguno", Handshake.None), ("XON/XOFF", Handshake.XOnXOff), ("RTS/CTS", Handshake.RequestToSend), ("RTS/CTS + XON/XOFF", Handshake.RequestToSendXOnXOff) };

        public ProfileDialog(Profile p, Mode mode, List<(string port, string desc)> coms)
        {
            _p = p;
            Text = mode == Mode.Connect ? "Conectar a " + p.ComPort : string.IsNullOrEmpty(p.Name) ? "Nueva sesión" : "Editar sesión";
            Icon = Theme.AppIcon;
            Font = Theme.Normal;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;

            var root = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, Location = new Point(Theme.S(12), Theme.S(12)), Padding = Theme.Pad(0, 0, 12, 12) };
            var head = Grid();
            Row(head, "Nombre", _name, 260);
            _proto.Items.AddRange(new object[] { "SSH", "Telnet", "Puerto serie" });
            Row(head, "Protocolo", _proto, 140);
            root.Controls.Add(head);

            Setup(_net);
            Row(_net, "Equipo (IP o nombre)", _host, 260);
            Row(_net, "Puerto", _port, 80);
            Row(_net, "Usuario", _user, 180);
            Row(_net, "Contraseña", _pass, 180);
            _net.Controls.Add(new Label()); _net.Controls.Add(_savePass);
            var keyRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
            _key.Width = Theme.S(200);
            var browse = Theme.Btn("…", 30);
            browse.Click += (s, e) =>
            {
                using (var d = new OpenFileDialog { Filter = "Claves privadas (*.ppk;*.pem;id_*;*.key)|*.ppk;*.pem;id_*;*.key|Todos (*.*)|*.*" })
                    if (d.ShowDialog(this) == DialogResult.OK) _key.Text = d.FileName;
            };
            keyRow.Controls.AddRange(new Control[] { _key, browse });
            Row(_net, "Clave privada (opcional)", keyRow, 0);
            root.Controls.Add(_net);

            Setup(_ser);
            foreach (var c in coms) _com.Items.Add(c.port + (c.desc.Length > 0 ? "  —  " + c.desc : ""));
            foreach (var v in Vendors) _vendor.Items.Add(v.baud > 0 ? $"{v.name} — {v.baud}" : v.name);
            Row(_ser, "Fabricante", _vendor, 300);
            Row(_ser, "Puerto COM", _com, 300);
            _baud.Items.AddRange(new object[] { "300", "1200", "2400", "4800", "9600", "14400", "19200", "38400", "57600", "115200", "230400", "460800", "921600" });
            Row(_ser, "Velocidad (baudios)", _baud, 100);
            _bits.Items.AddRange(new object[] { "5", "6", "7", "8" });
            Row(_ser, "Bits de datos", _bits, 60);
            foreach (var x in Parities) _parity.Items.Add(x.label);
            Row(_ser, "Paridad", _parity, 100);
            foreach (var x in Stops) _stop.Items.Add(x.label);
            Row(_ser, "Bits de parada", _stop, 60);
            foreach (var x in Flows) _flow.Items.Add(x.label);
            Row(_ser, "Control de flujo", _flow, 160);
            var hint = Theme.Label("Al elegir fabricante se rellenan velocidad y parámetros (8N1, sin control de flujo). Si cambias la velocidad a mano pasa a «Personalizado».", Theme.Small);
            hint.MaximumSize = new Size(Theme.S(440), 0);
            hint.Tag = "semantic"; hint.ForeColor = Theme.Muted;
            _ser.Controls.Add(new Label()); _ser.Controls.Add(hint);
            root.Controls.Add(_ser);

            var common = Grid();
            _enter.Items.AddRange(new object[] { "CR (\\r) — lo habitual", "LF (\\n)", "CR+LF (\\r\\n)" });
            Row(common, "La tecla Enter envía", _enter, 180);
            common.Controls.Add(new Label()); common.Controls.Add(_echo);
            if (mode == Mode.Connect) { common.Controls.Add(new Label()); common.Controls.Add(_saveToo); }
            root.Controls.Add(common);

            var buttons = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill, Margin = Theme.Pad(0, 8, 0, 0) };
            var ok = Theme.Btn(mode == Mode.Connect ? "Conectar" : "Guardar", 90);
            var cancel = Theme.Btn("Cancelar", 90);
            cancel.DialogResult = DialogResult.Cancel;
            ok.Click += (s, e) => Accept();
            buttons.Controls.AddRange(new Control[] { cancel, ok });
            root.Controls.Add(buttons);
            Controls.Add(root);
            AcceptButton = ok;
            CancelButton = cancel;

            // valores
            _name.Text = p.Name;
            _proto.SelectedIndex = (int)p.Protocol;
            _host.Text = p.Host; _port.Value = Math.Max(1, Math.Min(65535, p.Port)); _user.Text = p.User; _key.Text = p.KeyFile;
            var pw = p.Password;
            _pass.Text = pw ?? ""; _savePass.Checked = pw != null;
            _com.Text = p.ComPort;
            for (int i = 0; i < _com.Items.Count; i++) if (_com.Items[i].ToString().StartsWith(p.ComPort + " ") || _com.Items[i].ToString() == p.ComPort) _com.SelectedIndex = i;
            _baud.Text = p.Baud.ToString();
            _bits.SelectedItem = p.DataBits.ToString();
            _parity.SelectedIndex = Math.Max(0, Array.FindIndex(Parities, x => x.v == p.Parity));
            _stop.SelectedIndex = Math.Max(0, Array.FindIndex(Stops, x => x.v == p.StopBits));
            _flow.SelectedIndex = Math.Max(0, Array.FindIndex(Flows, x => x.v == p.Flow));
            SyncVendor();
            _vendor.SelectedIndexChanged += (s, e) => ApplyVendor();
            _baud.TextChanged += (s, e) => SyncVendor();
            _bits.SelectedIndexChanged += (s, e) => SyncVendor();
            _parity.SelectedIndexChanged += (s, e) => SyncVendor();
            _stop.SelectedIndexChanged += (s, e) => SyncVendor();
            _flow.SelectedIndexChanged += (s, e) => SyncVendor();
            _enter.SelectedIndex = p.Enter == "LF" ? 1 : p.Enter == "CRLF" ? 2 : 0;
            _echo.Checked = p.LocalEcho;
            _proto.SelectedIndexChanged += (s, e) =>
            {
                var proto = (Proto)_proto.SelectedIndex;
                if (proto == Proto.SSH && _port.Value == 23) _port.Value = 22;
                if (proto == Proto.Telnet && _port.Value == 22) _port.Value = 23;
                UpdateVisible();
            };
            if (mode == Mode.Connect) _proto.Enabled = false;
            UpdateVisible();
            Theme.Apply(this);
        }

        /// <summary>Rellena velocidad y parámetros con los del fabricante elegido.</summary>
        private void ApplyVendor()
        {
            if (_applyingVendor || _vendor.SelectedIndex < 0) return;
            var v = Vendors[_vendor.SelectedIndex];
            if (v.baud == 0) { _baud.Focus(); return; } // Personalizado: el usuario elige
            _applyingVendor = true;
            _baud.Text = v.baud.ToString();
            _bits.SelectedItem = "8";
            _parity.SelectedIndex = 0;
            _stop.SelectedIndex = 0;
            _flow.SelectedIndex = 0;
            _applyingVendor = false;
        }

        /// <summary>Marca el fabricante que encaja con los valores actuales; si no encaja ninguno, «Personalizado».</summary>
        private void SyncVendor()
        {
            if (_applyingVendor) return;
            int.TryParse(_baud.Text.Trim(), out var baud);
            var std = (_bits.SelectedItem as string) == "8" && _parity.SelectedIndex == 0 && _stop.SelectedIndex == 0 && _flow.SelectedIndex == 0;
            var current = _vendor.SelectedIndex >= 0 ? Vendors[_vendor.SelectedIndex] : default;
            int idx;
            if (std && current.baud == baud && baud > 0) idx = _vendor.SelectedIndex;             // sigue valiendo el elegido
            else if (std) { idx = Array.FindIndex(Vendors, v => v.baud == baud); if (idx < 0) idx = Vendors.Length - 1; }
            else idx = Vendors.Length - 1;
            if (idx != _vendor.SelectedIndex)
            {
                _applyingVendor = true;
                _vendor.SelectedIndex = idx;
                _applyingVendor = false;
            }
        }

        private static TableLayoutPanel Grid()
        {
            var t = new TableLayoutPanel();
            Setup(t);
            return t;
        }

        private static void Setup(TableLayoutPanel t)
        {
            t.AutoSize = true;
            t.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            t.ColumnCount = 2;
            t.Margin = Theme.Pad(0, 4, 0, 4);
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, Theme.S(170)));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        }

        private static void Row(TableLayoutPanel t, string label, Control c, int width)
        {
            var l = Theme.Label(label);
            l.Margin = Theme.Pad(0, 7, 6, 3);
            if (width > 0) c.Width = Theme.S(width);
            c.Margin = Theme.Pad(0, 3, 0, 3);
            t.Controls.Add(l);
            t.Controls.Add(c);
        }

        private void UpdateVisible()
        {
            var serial = _proto.SelectedIndex == 2;
            _net.Visible = !serial;
            _ser.Visible = serial;
            _user.Enabled = _pass.Enabled = _savePass.Enabled = _key.Enabled = _proto.SelectedIndex == 0;
        }

        private void Accept()
        {
            var p = _p.Clone();
            p.Protocol = (Proto)_proto.SelectedIndex;
            if (p.Protocol == Proto.Serial)
            {
                var com = _com.Text.Trim().Split(' ')[0].ToUpperInvariant();
                if (!com.StartsWith("COM")) { Warn("Indica un puerto COM (p. ej. COM3)."); return; }
                if (!int.TryParse(_baud.Text.Trim(), out var baud) || baud < 50 || baud > 4000000) { Warn("Velocidad no válida."); return; }
                p.ComPort = com; p.Baud = baud;
                p.DataBits = int.Parse(_bits.SelectedItem?.ToString() ?? "8");
                p.Parity = Parities[Math.Max(0, _parity.SelectedIndex)].v;
                p.StopBits = Stops[Math.Max(0, _stop.SelectedIndex)].v;
                p.Flow = Flows[Math.Max(0, _flow.SelectedIndex)].v;
            }
            else
            {
                if (_host.Text.Trim().Length == 0) { Warn("Indica el equipo (IP o nombre)."); _host.Focus(); return; }
                p.Host = _host.Text.Trim(); p.Port = (int)_port.Value; p.User = _user.Text.Trim(); p.KeyFile = _key.Text.Trim();
                p.Password = _savePass.Checked && p.Protocol == Proto.SSH ? _pass.Text : null;
            }
            p.Enter = _enter.SelectedIndex == 1 ? "LF" : _enter.SelectedIndex == 2 ? "CRLF" : "CR";
            p.LocalEcho = _echo.Checked;
            p.Name = _name.Text.Trim().Length > 0 ? _name.Text.Trim() : p.Describe();
            Result = p;
            DialogResult = DialogResult.OK;
            Close();
        }

        private void Warn(string msg) => MessageBox.Show(this, msg, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
}
