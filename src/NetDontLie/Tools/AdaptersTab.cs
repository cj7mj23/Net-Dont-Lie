using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Windows.Forms;
using NetDontLie.Net;
using NetDontLie.Ui;

namespace NetDontLie.Tools
{
    /// <summary>Lista de adaptadores con sus IP y edición de la configuración IPv4 (DHCP/estática, DNS).</summary>
    public sealed class AdaptersTab : UserControl
    {
        public event Action<string> PingRequested;
        public event Action<string> TraceRequested;

        private readonly ListView _list = Theme.List(("Adaptador", 170), ("Estado", 80), ("IPv4", 150), ("Puerta de enlace", 120),
            ("DNS", 190), ("DHCP", 55), ("MAC", 130), ("Velocidad", 80), ("Descripción", 260), ("DNS IPv6", 300));
        private readonly TextBox _details = new TextBox();
        private readonly RadioButton _dhcp = new RadioButton(), _static = new RadioButton();
        private readonly TextBox _ip = new TextBox(), _mask = new TextBox(), _gw = new TextBox(), _extra = new TextBox();
        private readonly RadioButton _dnsAuto = new RadioButton(), _dnsManual = new RadioButton();
        private readonly TextBox _dns1 = new TextBox(), _dns2 = new TextBox();
        private readonly Button _apply = Theme.Btn("Aplicar cambios…", 130);
        private readonly Button _toggle = Theme.Btn("Desactivar", 100);
        private readonly Label _adminNote = new Label();
        private readonly Timer _debounce = new Timer { Interval = 1500 };
        private List<NetworkInterface> _nics = new List<NetworkInterface>();
        private bool _busy;

        public AdaptersTab()
        {
            Dock = DockStyle.Fill;
            Font = Theme.Normal;

            var bar = Theme.Bar();
            var reload = Theme.Btn("Recargar");
            reload.Click += (s, e) => Reload();
            var renew = Theme.Btn("Renovar DHCP", 110);
            renew.Click += (s, e) => RunIpconfig("/renew", true);
            var release = Theme.Btn("Liberar DHCP", 110);
            release.Click += (s, e) => RunIpconfig("/release", true);
            var flush = Theme.Btn("Vaciar caché DNS", 125);
            flush.Click += (s, e) => RunIpconfig("/flushdns", false);
            _toggle.Click += (s, e) => ToggleAdapter();
            var ncpa = Theme.Btn("Conexiones de red", 130);
            ncpa.Click += (s, e) => { try { System.Diagnostics.Process.Start("ncpa.cpl"); } catch { } };
            var copy = Theme.Btn("Copiar todo", 100);
            copy.Click += (s, e) => { try { Clipboard.SetText(Theme.ListToText(_list, '\t')); } catch { } };
            bar.Controls.AddRange(new Control[] { reload, renew, release, flush, _toggle, ncpa, copy });

            var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, Panel1MinSize = 60, Panel2MinSize = 60 };
            Load += (s, e) => { try { split.SplitterDistance = Math.Max(80, split.Height * 38 / 100); } catch { } };
            split.Panel1.Controls.Add(_list);
            _list.SelectedIndexChanged += (s, e) => ShowSelected();
            var menu = new ContextMenuStrip();
            menu.Items.Add("Ping continuo a la puerta de enlace", null, (s, e) => { var g = SelectedGateway(); if (g != null) PingRequested?.Invoke(g); });
            menu.Items.Add("Traza a la puerta de enlace", null, (s, e) => { var g = SelectedGateway(); if (g != null) TraceRequested?.Invoke(g); });
            menu.Items.Add("Copiar detalles", null, (s, e) => { try { Clipboard.SetText(_details.Text); } catch { } });
            _list.ContextMenuStrip = menu;

            var bottom = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2 };
            bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
            bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, Theme.S(540)));
            _details.Multiline = true;
            _details.ReadOnly = true;
            _details.ScrollBars = ScrollBars.Both;
            _details.WordWrap = false;
            _details.Font = Theme.Mono;
            _details.Dock = DockStyle.Fill;
            _details.BackColor = Theme.Back;
            bottom.Controls.Add(_details, 0, 0);
            bottom.Controls.Add(BuildEditor(), 1, 0);
            split.Panel2.Controls.Add(bottom);

            Controls.Add(split);
            Controls.Add(bar);

            _debounce.Tick += (s, e) => { _debounce.Stop(); if (!_busy) Reload(); };
            NetworkChange.NetworkAddressChanged += OnNetChanged;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) NetworkChange.NetworkAddressChanged -= OnNetChanged;
            base.Dispose(disposing);
        }

        private void OnNetChanged(object s, EventArgs e)
        {
            if (IsHandleCreated) try { BeginInvoke((Action)(() => { _debounce.Stop(); _debounce.Start(); })); } catch { }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Reload();
        }

        private Control BuildEditor()
        {
            var g = new GroupBox { Text = "Configuración IPv4 del adaptador seleccionado", Dock = DockStyle.Fill, Padding = Theme.Pad(8) };
            var t = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, AutoScroll = true };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

            _dhcp.Text = "Obtener IP automáticamente (DHCP)";
            _static.Text = "Usar esta configuración:";
            _dnsAuto.Text = "DNS automáticos";
            _dnsManual.Text = "Usar estos DNS:";
            foreach (var r in new[] { _dhcp, _static, _dnsAuto, _dnsManual }) { r.AutoSize = true; r.Margin = Theme.Pad(3, 4, 3, 2); }
            var ipGroup = new Panel { AutoSize = true, Dock = DockStyle.Fill };
            var dnsGroup = new Panel { AutoSize = true, Dock = DockStyle.Fill };

            void Row(Control label, Control c)
            {
                t.Controls.Add(label);
                c.Dock = DockStyle.Fill;
                t.Controls.Add(c);
            }
            Label L(string s) => new Label { Text = s, AutoSize = true, Margin = Theme.Pad(18, 7, 3, 3) };

            var ipModes = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = Padding.Empty };
            ipModes.Controls.AddRange(new Control[] { _dhcp, _static });
            t.Controls.Add(ipModes); t.SetColumnSpan(ipModes, 2);
            Row(L("Dirección IP"), _ip);
            Row(L("Máscara o prefijo"), _mask);
            Row(L("Puerta de enlace"), _gw);
            _extra.Multiline = true;
            _extra.Height = Theme.S(40);
            _extra.ScrollBars = ScrollBars.Vertical;
            Row(L("IP adicionales\n(IP/prefijo por línea)"), _extra);

            var dnsModes = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = Theme.Pad(0, 6, 0, 0) };
            dnsModes.Controls.AddRange(new Control[] { _dnsAuto, _dnsManual });
            t.Controls.Add(dnsModes); t.SetColumnSpan(dnsModes, 2);
            Row(L("DNS preferido"), _dns1);
            Row(L("DNS alternativo"), _dns2);

            // Los RadioButton de un mismo contenedor se agrupan solos: cada pareja está en su propio FlowLayoutPanel.
            _dhcp.CheckedChanged += (s, e) => UpdateEnabled();
            _dnsAuto.CheckedChanged += (s, e) => UpdateEnabled();

            var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = Theme.Pad(0, 6, 0, 0) };
            _apply.Click += (s, e) => Apply();
            var revert = Theme.Btn("Deshacer", 90);
            revert.Click += (s, e) => ShowSelected();
            buttons.Controls.AddRange(new Control[] { _apply, revert });
            t.Controls.Add(buttons); t.SetColumnSpan(buttons, 2);

            _adminNote.AutoSize = true;
            _adminNote.MaximumSize = Theme.Sz(500, 0);
            _adminNote.ForeColor = Theme.Muted;
            _adminNote.Font = Theme.Small;
            _adminNote.Text = Elevation.IsAdmin
                ? "Ejecutando como administrador: los cambios se aplican directamente."
                : "Al aplicar, Windows pedirá permiso de administrador (UAC) solo para este cambio.";
            t.Controls.Add(_adminNote); t.SetColumnSpan(_adminNote, 2);

            g.Controls.Add(t);
            return g;
        }

        private void UpdateEnabled()
        {
            var st = _static.Checked;
            _ip.Enabled = _mask.Enabled = _gw.Enabled = _extra.Enabled = st;
            _dns1.Enabled = _dns2.Enabled = _dnsManual.Checked;
        }

        private NetworkInterface Selected =>
            _list.SelectedItems.Count == 0 ? null : _list.SelectedItems[0].Tag as NetworkInterface;

        private string SelectedGateway()
        {
            var n = Selected;
            return n == null ? null : NetInfo.GetGateway(n)?.ToString();
        }

        public void Reload()
        {
            var selId = Selected?.Id;
            _nics = NetInfo.GetUsableInterfaces().ToList();
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (var n in _nics)
            {
                var up = n.OperationalStatus == OperationalStatus.Up;
                var v4 = string.Join(", ", NetInfo.GetIPv4(n).Select(u => u.Address + "/" + u.PrefixLength));
                var allDns = NetInfo.GetDns(n).Select(a => a.ToString()).Distinct().ToList();
                var dns = string.Join(", ", allDns.Where(a => !a.Contains(":")));
                var dns6 = string.Join(", ", allDns.Where(a => a.Contains(":")));
                var it = new ListViewItem(new[]
                {
                    n.Name, StatusText(n.OperationalStatus), v4, NetInfo.GetGateway(n)?.ToString() ?? "",
                    dns, NetInfo.IsDhcp(n) ? "Sí" : "No", NetInfo.FormatMac(n), up ? NetInfo.FormatSpeed(n.Speed) : "",
                    n.Description, dns6
                }) { Tag = n };
                if (!up) it.ForeColor = Theme.Muted;
                _list.Items.Add(it);
                if (n.Id == selId) it.Selected = true;
            }
            if (_list.SelectedItems.Count == 0 && _list.Items.Count > 0)
            {
                var primary = NetInfo.GetPrimaryInterface();
                var it = _list.Items.Cast<ListViewItem>().FirstOrDefault(i => ((NetworkInterface)i.Tag).Id == primary?.Id) ?? _list.Items[0];
                it.Selected = true;
            }
            _list.EndUpdate();
            ShowSelected();
        }

        private static string StatusText(OperationalStatus s)
        {
            switch (s)
            {
                case OperationalStatus.Up: return "Conectado";
                case OperationalStatus.Down: return "Desconectado";
                case OperationalStatus.Testing: return "Probando";
                case OperationalStatus.Dormant: return "Inactivo";
                case OperationalStatus.NotPresent: return "No presente";
                case OperationalStatus.LowerLayerDown: return "Capa inferior caída";
                default: return "Desconocido";
            }
        }

        private void ShowSelected()
        {
            var n = Selected;
            if (n == null) { _details.Text = ""; _apply.Enabled = false; return; }
            _apply.Enabled = true;
            _toggle.Text = n.OperationalStatus == OperationalStatus.Up ? "Desactivar" : "Activar";
            _details.Text = Describe(n);

            var dhcp = NetInfo.IsDhcp(n);
            _dhcp.Checked = dhcp; _static.Checked = !dhcp;
            var v4 = NetInfo.GetIPv4(n);
            var first = v4.FirstOrDefault();
            _ip.Text = first?.Address.ToString() ?? "";
            _mask.Text = first != null ? NetInfo.PrefixToMask(first.PrefixLength) : "";
            _gw.Text = NetInfo.GetGateway(n)?.AddressFamily == AddressFamily.InterNetwork ? NetInfo.GetGateway(n).ToString() : "";
            _extra.Text = string.Join(Environment.NewLine, v4.Skip(1).Select(u => u.Address + "/" + u.PrefixLength));
            var staticDns = NetInfo.HasStaticDns(n);
            _dnsManual.Checked = staticDns; _dnsAuto.Checked = !staticDns;
            var dns = NetInfo.GetDns(n).Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
            _dns1.Text = dns.Count > 0 ? dns[0].ToString() : "";
            _dns2.Text = dns.Count > 1 ? dns[1].ToString() : "";
            UpdateEnabled();
        }

        private static string Describe(NetworkInterface n)
        {
            var sb = new StringBuilder();
            void A(string k, object v) { if (v != null && v.ToString().Length > 0) sb.AppendLine(k.PadRight(22) + v); }
            A("Nombre", n.Name);
            A("Descripción", n.Description);
            A("Tipo", n.NetworkInterfaceType);
            A("Estado", StatusText(n.OperationalStatus));
            A("Velocidad", NetInfo.FormatSpeed(n.Speed));
            A("MAC", NetInfo.FormatMac(n));
            try
            {
                var p = n.GetIPProperties();
                var p4 = p.GetIPv4Properties();
                A("Índice IPv4", p4?.Index);
                A("MTU", p4?.Mtu);
                A("DHCP", p4 != null && p4.IsDhcpEnabled ? "Sí" : "No");
                foreach (var d in p.DhcpServerAddresses) A("Servidor DHCP", d);
                foreach (var u in NetInfo.GetIPv4(n))
                {
                    var lease = u.DhcpLeaseLifetime > 0 && u.DhcpLeaseLifetime < uint.MaxValue
                        ? "  (concesión " + TimeSpan.FromSeconds(u.DhcpLeaseLifetime).ToString(@"d\.hh\:mm\:ss") + ")" : "";
                    A("IPv4", u.Address + "/" + u.PrefixLength + "  " + NetInfo.PrefixToMask(u.PrefixLength) + lease);
                }
                foreach (var gw in p.GatewayAddresses) A("Puerta de enlace", gw.Address);
                var manual = NetInfo.HasStaticDns(n) ? " (manual)" : "";
                foreach (var d in p.DnsAddresses.Select(x => x.ToString()).Distinct().Where(x => !x.Contains(":"))) A("DNS" + manual, d);
                foreach (var d in p.DnsAddresses.Select(x => x.ToString()).Distinct().Where(x => x.Contains(":"))) A("DNS IPv6", d);
                A("Sufijo DNS", p.DnsSuffix);
                foreach (var w in p.WinsServersAddresses) A("WINS", w);
                foreach (var u in NetInfo.GetIPv6(n)) A("IPv6", u.Address + "/" + u.PrefixLength);
                A("NetBIOS/WINS activo", p4 != null && p4.UsesWins ? "Sí" : null);
                A("Reenvío", p4 != null && p4.IsForwardingEnabled ? "Sí" : null);
            }
            catch (Exception ex) { A("Error", ex.Message); }
            A("Id", n.Id);
            return sb.ToString();
        }

        private static string Q(string name) => "name=\"" + name + "\"";

        private async void Apply()
        {
            var n = Selected;
            if (n == null) return;
            var cmds = new List<SysCommand>();
            if (_dhcp.Checked)
            {
                cmds.Add(new SysCommand("netsh", "interface ipv4 set address " + Q(n.Name) + " source=dhcp"));
            }
            else
            {
                var ip = _ip.Text.Trim();
                var mask = NetInfo.ParseMask(_mask.Text);
                var gw = _gw.Text.Trim();
                if (!NetInfo.IsIPv4(ip)) { Warn("La dirección IP no es válida."); _ip.Focus(); return; }
                if (mask == null) { Warn("La máscara no es válida (usa 255.255.255.0 o /24)."); _mask.Focus(); return; }
                if (gw.Length > 0 && !NetInfo.IsIPv4(gw)) { Warn("La puerta de enlace no es válida."); _gw.Focus(); return; }
                if (gw.Length > 0 && !SameSubnet(ip, gw, mask)
                    && MessageBox.Show(this, "La puerta de enlace no está en la misma subred que la IP. ¿Continuar igualmente?",
                        "Comprobación", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                cmds.Add(new SysCommand("netsh", $"interface ipv4 set address {Q(n.Name)} source=static address={ip} mask={mask} gateway={(gw.Length > 0 ? gw : "none")}"));
                foreach (var line in _extra.Lines.Select(l => l.Trim()).Where(l => l.Length > 0))
                {
                    var parts = line.Split(new[] { '/', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    var m = parts.Length > 1 ? NetInfo.ParseMask(parts[1]) : mask;
                    if (!NetInfo.IsIPv4(parts[0]) || m == null) { Warn("IP adicional no válida: " + line); return; }
                    cmds.Add(new SysCommand("netsh", $"interface ipv4 add address {Q(n.Name)} address={parts[0]} mask={m}"));
                }
            }
            if (_dnsAuto.Checked)
            {
                cmds.Add(new SysCommand("netsh", "interface ipv4 set dnsservers " + Q(n.Name) + " source=dhcp"));
            }
            else
            {
                var d1 = _dns1.Text.Trim(); var d2 = _dns2.Text.Trim();
                if (d1.Length > 0 && !NetInfo.IsIPv4(d1)) { Warn("El DNS preferido no es válido."); return; }
                if (d2.Length > 0 && !NetInfo.IsIPv4(d2)) { Warn("El DNS alternativo no es válido."); return; }
                if (d1.Length == 0) { d1 = d2; d2 = ""; }
                cmds.Add(new SysCommand("netsh", $"interface ipv4 set dnsservers {Q(n.Name)} source=static address={(d1.Length > 0 ? d1 : "none")} register=primary validate=no"));
                if (d2.Length > 0)
                    cmds.Add(new SysCommand("netsh", $"interface ipv4 add dnsservers {Q(n.Name)} address={d2} index=2 validate=no"));
            }

            var primary = NetInfo.GetPrimaryInterface();
            var warn = primary != null && primary.Id == n.Id
                ? "\n\nATENCIÓN: es el adaptador por el que sales a Internet; si estás conectado en remoto podrías perder la conexión."
                : "";
            if (MessageBox.Show(this, "Se van a ejecutar estos comandos sobre «" + n.Name + "»:\n\n" +
                                      string.Join("\n", cmds.Select(c => c.ToString())) + warn + "\n\n¿Aplicar?",
                    "Confirmar cambio de red", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            await Run(cmds, "Cambio de configuración");
        }

        private static bool SameSubnet(string ip, string gw, string mask)
        {
            var a = IPAddress.Parse(ip).GetAddressBytes();
            var b = IPAddress.Parse(gw).GetAddressBytes();
            var m = IPAddress.Parse(mask).GetAddressBytes();
            for (int i = 0; i < 4; i++) if ((a[i] & m[i]) != (b[i] & m[i])) return false;
            return true;
        }

        private async void ToggleAdapter()
        {
            var n = Selected;
            if (n == null) return;
            var disable = n.OperationalStatus == OperationalStatus.Up;
            if (disable && MessageBox.Show(this, "¿Desactivar el adaptador «" + n.Name + "»? Perderás la conexión que vaya por él.",
                    "Confirmar", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            await Run(new List<SysCommand> { new SysCommand("netsh", "interface set interface " + Q(n.Name) + " admin=" + (disable ? "disabled" : "enabled")) },
                disable ? "Desactivar adaptador" : "Activar adaptador");
        }

        private async void RunIpconfig(string verb, bool perAdapter)
        {
            var n = Selected;
            if (perAdapter && n == null) return;
            if (verb == "/release" && MessageBox.Show(this, "¿Liberar la IP DHCP de «" + n.Name + "»? El adaptador se quedará sin IP hasta renovar.",
                    "Confirmar", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            var cmd = new SysCommand("ipconfig", verb + (perAdapter ? " \"" + n.Name + "\"" : ""));
            // ipconfig suele funcionar sin elevación: se intenta primero así y solo si falla se pide UAC.
            _busy = true;
            UseWaitCursor = true;
            try
            {
                var local = await System.Threading.Tasks.Task.Run(() => Elevation.RunLocal(new[] { cmd }));
                if (local.Success) { ShowResult("ipconfig " + verb, local); Reload(); return; }
            }
            finally { UseWaitCursor = false; _busy = false; }
            await Run(new List<SysCommand> { cmd }, "ipconfig " + verb);
        }

        private async System.Threading.Tasks.Task Run(List<SysCommand> cmds, string title)
        {
            _busy = true;
            UseWaitCursor = true;
            try
            {
                var res = await Elevation.RunAsync(cmds);
                if (!res.Cancelled) ShowResult(title, res);
            }
            finally
            {
                UseWaitCursor = false;
                _busy = false;
            }
            await System.Threading.Tasks.Task.Delay(1500);
            Reload();
        }

        private void ShowResult(string title, CommandResult res)
        {
            MessageBox.Show(this, (res.Success ? "Hecho.\n\n" : "Ha habido errores:\n\n") + Trim(res.Output), title,
                MessageBoxButtons.OK, res.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private static string Trim(string s) => s.Length > 2500 ? s.Substring(0, 2500) + "…" : s;

        private void Warn(string msg) => MessageBox.Show(this, msg, "Dato no válido", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
}
