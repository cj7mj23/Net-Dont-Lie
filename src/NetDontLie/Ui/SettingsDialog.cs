using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace NetDontLie.Ui
{
    public sealed class SettingsDialog : Form
    {
        private readonly TextBox _targets = new TextBox();
        private readonly CheckBox _pubEnabled = new CheckBox();
        private readonly TextBox _services = new TextBox();
        private readonly NumericUpDown _refresh = new NumericUpDown();

        public SettingsDialog()
        {
            
            Text = "Ajustes del panel principal";
            Icon = Theme.AppIcon;
            Font = Theme.Normal;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = Theme.Sz(520, 430);
            AutoScaleMode = AutoScaleMode.None;

            var s = Settings.Current;
            var l1 = Theme.Label("Destinos de latencia (uno por línea: Nombre = host o IP).\n{gateway} = puerta de enlace actual, {dns} = DNS actual.");
            l1.Location = Theme.P(12, 8);
            _targets.Multiline = true;
            _targets.ScrollBars = ScrollBars.Vertical;
            _targets.Font = Theme.Mono;
            _targets.Location = Theme.P(14, 48);
            _targets.Size = Theme.Sz(492, 150);
            _targets.Text = string.Join(Environment.NewLine, s.LatencyTargets.Select(t => t.Key + " = " + t.Value));

            _pubEnabled.Text = "Consultar la IP pública de salida";
            _pubEnabled.AutoSize = true;
            _pubEnabled.Checked = s.PublicIpEnabled;
            _pubEnabled.Location = Theme.P(14, 212);

            var l2 = Theme.Label("Servicios (separados por ;). Se prueban en orden; solo se hace un GET, sin enviar datos:");
            l2.Location = Theme.P(12, 238);
            _services.Location = Theme.P(14, 262);
            _services.Width = Theme.S(492);
            _services.Text = s.PublicIpServices;

            var l3 = Theme.Label("Actualizar cada (minutos):");
            l3.Location = Theme.P(12, 296);
            _refresh.Location = Theme.P(180, 294);
            _refresh.Minimum = 1; _refresh.Maximum = 1440;
            _refresh.Value = s.PublicIpRefreshMinutes;
            _refresh.Width = Theme.S(70);

            var where = Theme.Label("Fichero de ajustes: " + (Settings.FilePath ?? "(se creará junto al .exe al guardar)"), Theme.Small, Theme.Muted);
            where.Location = Theme.P(12, 334);
            where.MaximumSize = Theme.Sz(495, 0);

            var ok = new Button { Text = "Guardar", DialogResult = DialogResult.None, Location = Theme.P(330, 390), Size = Theme.Sz(85, 28) };
            var cancel = new Button { Text = "Cancelar", DialogResult = DialogResult.Cancel, Location = Theme.P(421, 390), Size = Theme.Sz(85, 28) };
            ok.Click += (o, e) => SaveAndClose();
            AcceptButton = ok;
            CancelButton = cancel;
            Controls.AddRange(new Control[] { l1, _targets, _pubEnabled, l2, _services, l3, _refresh, where, ok, cancel });
            Theme.Apply(this);
        }

        private void SaveAndClose()
        {
            var list = new List<KeyValuePair<string, string>>();
            foreach (var raw in _targets.Lines)
            {
                var line = raw.Trim();
                if (line.Length == 0) continue;
                var i = line.IndexOf('=');
                string name, host;
                if (i > 0) { name = line.Substring(0, i).Trim(); host = line.Substring(i + 1).Trim(); }
                else { name = line; host = line; }
                if (host.Length == 0 || name.Contains("|")) continue;
                list.Add(new KeyValuePair<string, string>(name, host));
            }
            if (list.Count == 0)
            {
                MessageBox.Show(this, "Indica al menos un destino.", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            var s = Settings.Current;
            s.LatencyTargets = list;
            s.PublicIpEnabled = _pubEnabled.Checked;
            s.PublicIpServices = string.IsNullOrWhiteSpace(_services.Text) ? Net.PublicIp.DefaultServices : _services.Text.Trim();
            s.PublicIpRefreshMinutes = (int)_refresh.Value;
            if (s.Save() == null)
                MessageBox.Show(this, "No se pudieron guardar los ajustes en disco (se aplican hasta cerrar la app).",
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
