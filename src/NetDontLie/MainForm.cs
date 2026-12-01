using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using NetDontLie.Net;
using NetDontLie.Tools;
using NetDontLie.Ui;

namespace NetDontLie
{
    public sealed class MainForm : Form
    {
        private readonly ThemedTabControl _tabs = new ThemedTabControl();
        private readonly TabPage _pAdapters = new TabPage("Adaptadores");
        private readonly TabPage _pPing = new TabPage("Ping");
        private readonly TabPage _pTrace = new TabPage("Traza (MTR)");
        private readonly TabPage _pTcp = new TabPage("Puerto TCP");
        private readonly TabPage _pDns = new TabPage("nslookup");
        private readonly TabPage _pCapture = new TabPage("Captura");
        private readonly TabPage _pTerm = new TabPage("Terminal");
        private readonly TabPage _pScan = new TabPage("Escáner");
        private readonly TcpingTab _tcp = new TcpingTab();
        private readonly TerminalTab _term = new TerminalTab();
        private readonly PingTab _ping = new PingTab();
        private readonly TraceTab _trace = new TraceTab();
        private readonly ToolStripDropDownButton _look = new ToolStripDropDownButton("Apariencia");
        private readonly ToolStripMenuItem _menuTheme = new ToolStripMenuItem("&Tema");
        private DashboardPanel _dash;

        public MainForm()
        {
            AutoScaleMode = AutoScaleMode.None;
            Text = Program.AppName + " " + Program.Version + (Elevation.IsAdmin ? "  [Administrador]" : "");
            Icon = Theme.AppIcon;
            Font = Theme.Normal;
            StartPosition = FormStartPosition.CenterScreen;
            Size = Theme.Sz(1320, 860);
            MinimumSize = Theme.Sz(960, 600);

            var dash = _dash = new DashboardPanel();
            dash.AppearanceItems = ThemeItems;
            dash.TraceRequested += OpenTrace;
            dash.PingRequested += OpenPing;

            var adapters = new AdaptersTab();
            adapters.PingRequested += OpenPing;
            adapters.TraceRequested += OpenTrace;
            _pAdapters.Controls.Add(adapters);
            _pPing.Controls.Add(_ping);
            _pTrace.Controls.Add(_trace);
            _pTcp.Controls.Add(_tcp);
            var scanner = new ScannerTab();
            scanner.PingRequested += OpenPing;
            scanner.TraceRequested += OpenTrace;
            scanner.TcpRequested += (h, port) => { _tabs.SelectedTab = _pTcp; _tcp.StartFor(h, port); };
            scanner.TerminalRequested += (ssh, h, port) => { _tabs.SelectedTab = _pTerm; _term.OpenQuick(ssh, h, port); };
            _pScan.Controls.Add(scanner);
            _pDns.Controls.Add(new NslookupTab());
            _pCapture.Controls.Add(new CaptureTab());
            _pTerm.Controls.Add(_term);
            _tabs.TabPages.AddRange(new[] { _pAdapters, _pScan, _pPing, _pTrace, _pTcp, _pDns, _pCapture, _pTerm });
            _tabs.Dock = DockStyle.Fill;
            _tabs.Padding = Theme.P(9, 5);
            _tabs.Font = Theme.Normal;

            var status = new StatusStrip { SizingGrip = true };
            var lbl = new ToolStripStatusLabel(Elevation.IsAdmin ? "Administrador" : "Usuario estándar")
            { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
            status.Items.Add(lbl);
            if (!Elevation.IsAdmin)
            {
                var elev = new ToolStripButton("Reiniciar como administrador") { DisplayStyle = ToolStripItemDisplayStyle.Text };
                elev.Click += (s, e) => { if (Elevation.RestartAsAdmin()) Close(); };
                status.Items.Add(elev);
            }
            BuildLookMenu();
            status.Items.Add(_look);
            var about = new ToolStripButton("Acerca de") { DisplayStyle = ToolStripItemDisplayStyle.Text };
            about.Click += (s, e) => ShowAbout();
            status.Items.Add(about);

            // Barra de menú (arriba del todo)
            var menu = new MenuStrip { Font = Theme.Normal, Padding = Theme.Pad(4, 2, 0, 2) };
            var mFile = new ToolStripMenuItem("&Archivo");
            if (!Elevation.IsAdmin)
                mFile.DropDownItems.Add("Reiniciar como &administrador", null, (s, e) => { if (Elevation.RestartAsAdmin()) Close(); });
            mFile.DropDownItems.Add(new ToolStripSeparator());
            mFile.DropDownItems.Add("&Salir", null, (s, e) => Close());
            var mView = new ToolStripMenuItem("&Ver");
            mView.DropDownItems.Add(_menuTheme);
            var editTheme = new ToolStripMenuItem("&Editar tema…", null, (s, e) => EditTheme()) { ShortcutKeys = Keys.Control | Keys.T };
            mView.DropDownItems.Add(editTheme);
            mView.DropDownItems.Add(new ToolStripSeparator());
            mView.DropDownItems.Add("&Ajustes del panel principal…", null, (s, e) => _dash.OpenSettings());
            var mTools = new ToolStripMenuItem("&Herramientas");
            foreach (TabPage tp in _tabs.TabPages)
            {
                var page = tp;
                mTools.DropDownItems.Add(page.Text, null, (s, e) => _tabs.SelectedTab = page);
            }
            mTools.DropDownItems.Add(new ToolStripSeparator());
            mTools.DropDownItems.Add("Administrador de &dispositivos", null, (s, e) => TerminalTab.OpenDeviceManager(this));
            mTools.DropDownItems.Add("&Conexiones de red (ncpa.cpl)", null, (s, e) => { try { System.Diagnostics.Process.Start("ncpa.cpl"); } catch { } });
            var mHelp = new ToolStripMenuItem("A&yuda");
            mHelp.DropDownItems.Add("&Acerca de", null, (s, e) => ShowAbout());
            menu.Items.AddRange(new ToolStripItem[] { mFile, mView, mTools, mHelp });
            MainMenuStrip = menu;

            Controls.Add(_tabs);
            Controls.Add(dash);
            Controls.Add(status);
            Controls.Add(menu);
            Theme.Apply(this);
            Theme.Changed += BuildLookMenu;
        }

        /// <summary>Elementos de tema: uno por tema predefinido (marcado el activo) y «Editar tema…».</summary>
        private ToolStripItem[] ThemeItems()
        {
            var list = new System.Collections.Generic.List<ToolStripItem>();
            var current = Settings.Current.ThemePreset;
            var custom = Settings.Current.ThemeColors.Count > 0;
            foreach (var p in Palette.Presets)
            {
                var name = p.Name;
                var item = new ToolStripMenuItem("Tema " + name.ToLowerInvariant()) { Checked = name == current && !custom };
                item.Click += (s, e) => Theme.SetPalette(Palette.Presets.First(x => x.Name == name), name, null, true);
                list.Add(item);
            }
            if (custom) list.Add(new ToolStripMenuItem(current + " (personalizado)") { Checked = true, Enabled = false });
            list.Add(new ToolStripSeparator());
            list.Add(new ToolStripMenuItem("Editar tema…", null, (s, e) => EditTheme()));
            return list.ToArray();
        }

        private void BuildLookMenu()
        {
            _look.DropDownItems.Clear();
            _look.DropDownItems.AddRange(ThemeItems());
            _menuTheme.DropDownItems.Clear();
            _menuTheme.DropDownItems.AddRange(ThemeItems().Where(i => !(i is ToolStripSeparator) && i.Text != "Editar tema…").ToArray());
        }

        private void EditTheme()
        {
            using (var d = new ThemeDialog()) d.ShowDialog(this);
        }

        private void ShowAbout()
        {
            MessageBox.Show(this, Program.AppName + " " + Program.Version + "\n\nCreado por Maverick", "Acerca de",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            Theme.Changed -= BuildLookMenu;
            base.OnFormClosed(e);
        }

        private void OpenPing(string host)
        {
            _tabs.SelectedTab = _pPing;
            _ping.StartFor(host);
        }

        private void OpenTrace(string host)
        {
            _tabs.SelectedTab = _pTrace;
            _trace.StartFor(host);
        }
    }
}
