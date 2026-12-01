using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;

namespace NetDontLie.Ui
{
    /// <summary>Editor del tema: parte de un tema predefinido y permite cambiar cada color con vista previa en directo.</summary>
    public sealed class ThemeDialog : Form
    {
        private readonly ComboBox _preset = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        private readonly Dictionary<string, (Button swatch, TextBox hex)> _rows = new Dictionary<string, (Button, TextBox)>();
        private readonly Palette _original = Theme.Current.Clone();
        private readonly string _originalPreset = Settings.Current.ThemePreset;
        private readonly Dictionary<string, string> _originalCustom = new Dictionary<string, string>(Settings.Current.ThemeColors);
        private Palette _base;     // tema predefinido de partida
        private Palette _work;     // tema en edición
        private bool _loading;

        public ThemeDialog()
        {
            Text = "Editar tema";
            Icon = Theme.AppIcon;
            Font = Theme.Normal;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = Theme.Pad(12);

            var t = new TableLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 3, Location = new Point(Theme.S(12), Theme.S(12)) };
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            t.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

            var lp = Theme.Label("Tema base:");
            _preset.Width = Theme.S(180);
            foreach (var p in Palette.Presets) _preset.Items.Add(p.Name);
            t.Controls.Add(lp);
            t.Controls.Add(_preset);
            t.SetColumnSpan(_preset, 2);

            foreach (var (key, label) in Palette.Tokens)
            {
                var l = Theme.Label(label);
                var sw = new Button { Width = Theme.S(56), Height = Theme.S(24), FlatStyle = FlatStyle.Flat, UseVisualStyleBackColor = false, Margin = Theme.Pad(3, 3, 3, 3), Tag = "swatch" };
                var hex = new TextBox { Width = Theme.S(80), Margin = Theme.Pad(3, 4, 3, 3), Font = Theme.Mono };
                var k = key;
                sw.Click += (s, e) => Pick(k);
                hex.Leave += (s, e) => FromHex(k);
                hex.KeyDown += (s, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; FromHex(k); } };
                _rows[key] = (sw, hex);
                t.Controls.Add(l); t.Controls.Add(sw); t.Controls.Add(hex);
            }

            var note = Theme.Label("Los cambios se ven al momento en la ventana principal.", Theme.Small);
            note.Tag = "semantic";
            note.ForeColor = Theme.Muted;
            t.Controls.Add(note);
            t.SetColumnSpan(note, 3);

            var buttons = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.RightToLeft, Dock = DockStyle.Fill, Margin = Theme.Pad(0, 10, 0, 0) };
            var save = Theme.Btn("Guardar", 90);
            var cancel = Theme.Btn("Cancelar", 90);
            var reset = Theme.Btn("Restablecer colores", 140);
            buttons.Controls.AddRange(new Control[] { save, cancel, reset });
            t.Controls.Add(buttons);
            t.SetColumnSpan(buttons, 3);
            Controls.Add(t);

            save.Click += (s, e) => { Theme.SetPalette(_work, _base.Name, Diff(), true); DialogResult = DialogResult.OK; Close(); };
            cancel.Click += (s, e) => Close();
            reset.Click += (s, e) => LoadPalette(_base.Clone());
            CancelButton = cancel;
            _preset.SelectedIndexChanged += (s, e) =>
            {
                if (_loading) return;
                _base = Palette.Presets[_preset.SelectedIndex];
                LoadPalette(_base.Clone());
            };
            FormClosed += (s, e) =>
            {
                if (DialogResult != DialogResult.OK) Theme.SetPalette(_original, _originalPreset, _originalCustom, false);
            };

            _base = Palette.Presets.FirstOrDefault(p => p.Name == Settings.Current.ThemePreset) ?? Palette.Light();
            _loading = true;
            _preset.SelectedIndex = Array.FindIndex(Palette.Presets, p => p.Name == _base.Name);
            _loading = false;
            _work = Theme.Current.Clone();
            Refresh(false);
            Theme.Apply(this);
            PaintSwatches();
        }

        private void LoadPalette(Palette p)
        {
            _work = p;
            Refresh(true);
        }

        private void Refresh(bool preview)
        {
            foreach (var kv in _rows) kv.Value.hex.Text = Palette.ToHex(_work.Get(kv.Key));
            PaintSwatches();
            if (preview) Preview();
        }

        private void PaintSwatches()
        {
            foreach (var kv in _rows)
            {
                var c = _work.Get(kv.Key);
                kv.Value.swatch.BackColor = c;
                kv.Value.swatch.FlatAppearance.BorderColor = Theme.Border;
                kv.Value.swatch.FlatAppearance.MouseOverBackColor = c;
            }
        }

        private void Preview()
        {
            _work.Name = _base.Name;
            Theme.SetPalette(_work.Clone(), _base.Name, null, false);
            PaintSwatches();
        }

        private void Pick(string key)
        {
            using (var dlg = new ColorDialog { Color = _work.Get(key), FullOpen = true, AnyColor = true })
            {
                if (dlg.ShowDialog(this) != DialogResult.OK) return;
                _work.Set(key, dlg.Color);
                _rows[key].hex.Text = Palette.ToHex(dlg.Color);
                Preview();
            }
        }

        private void FromHex(string key)
        {
            if (Palette.TryHex(_rows[key].hex.Text, out var c))
            {
                if (c.ToArgb() == _work.Get(key).ToArgb()) return;
                _work.Set(key, c);
                Preview();
            }
            else _rows[key].hex.Text = Palette.ToHex(_work.Get(key));
        }

        /// <summary>Solo se guardan los colores que difieren del tema base.</summary>
        private Dictionary<string, string> Diff()
        {
            var d = new Dictionary<string, string>();
            foreach (var (key, _) in Palette.Tokens)
                if (_work.Get(key).ToArgb() != _base.Get(key).ToArgb()) d[key] = Palette.ToHex(_work.Get(key));
            return d;
        }
    }
}
