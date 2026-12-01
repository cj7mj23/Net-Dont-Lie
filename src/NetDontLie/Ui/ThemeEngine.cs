using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace NetDontLie.Ui
{
    /// <summary>Paleta de colores editable. Cada token tiene una clave (para el .ini) y un nombre para el editor.</summary>
    public sealed class Palette
    {
        public string Name = "Personalizado";
        public Color Surface, Fore, Back, Muted, Accent, Border, PanelBack, TileBack, TileBorder, TextMain, TextDim, Down, Up;

        public bool IsDark => Back.GetBrightness() < 0.45f;

        public static readonly (string key, string label)[] Tokens =
        {
            ("surface", "Fondo de la ventana"),
            ("fore", "Texto"),
            ("back", "Fondo de listas y campos"),
            ("muted", "Texto secundario"),
            ("accent", "Color de acento (pestaña activa, botones)"),
            ("border", "Bordes"),
            ("panelBack", "Panel principal: fondo"),
            ("tileBack", "Panel principal: recuadros"),
            ("tileBorder", "Panel principal: borde de recuadros"),
            ("textMain", "Panel principal: texto"),
            ("textDim", "Panel principal: texto secundario"),
            ("down", "Gráfica: bajada"),
            ("up", "Gráfica: subida"),
        };

        public Color Get(string key)
        {
            switch (key)
            {
                case "surface": return Surface; case "fore": return Fore; case "back": return Back; case "muted": return Muted;
                case "accent": return Accent; case "border": return Border; case "panelBack": return PanelBack; case "tileBack": return TileBack;
                case "tileBorder": return TileBorder; case "textMain": return TextMain; case "textDim": return TextDim;
                case "down": return Down; case "up": return Up;
                default: return Color.Magenta;
            }
        }

        public void Set(string key, Color c)
        {
            switch (key)
            {
                case "surface": Surface = c; break; case "fore": Fore = c; break; case "back": Back = c; break; case "muted": Muted = c; break;
                case "accent": Accent = c; break; case "border": Border = c; break; case "panelBack": PanelBack = c; break; case "tileBack": TileBack = c; break;
                case "tileBorder": TileBorder = c; break; case "textMain": TextMain = c; break; case "textDim": TextDim = c; break;
                case "down": Down = c; break; case "up": Up = c; break;
            }
        }

        public Palette Clone() => (Palette)MemberwiseClone();

        private static Color C(int r, int g, int b) => Color.FromArgb(r, g, b);

        public static Palette Light() => new Palette
        {
            Name = "Claro",
            Surface = C(243, 245, 248), Fore = C(25, 30, 38), Back = C(255, 255, 255), Muted = C(110, 118, 130),
            Accent = C(0, 110, 210), Border = C(205, 210, 218),
            PanelBack = C(17, 30, 50), TileBack = C(26, 43, 68), TileBorder = C(44, 66, 98), TextMain = C(235, 241, 248), TextDim = C(140, 160, 186),
            Down = C(46, 214, 140), Up = C(90, 168, 255)
        };

        public static Palette Dark() => new Palette
        {
            Name = "Oscuro",
            Surface = C(32, 34, 38), Fore = C(228, 231, 236), Back = C(24, 25, 28), Muted = C(150, 156, 166),
            Accent = C(78, 154, 255), Border = C(62, 66, 74),
            PanelBack = C(20, 22, 26), TileBack = C(34, 37, 43), TileBorder = C(56, 60, 70), TextMain = C(236, 239, 244), TextDim = C(150, 158, 170),
            Down = C(46, 214, 140), Up = C(90, 168, 255)
        };

        public static Palette Night() => new Palette
        {
            Name = "Azul noche",
            Surface = C(22, 32, 48), Fore = C(226, 234, 245), Back = C(15, 23, 36), Muted = C(140, 158, 184),
            Accent = C(64, 196, 255), Border = C(46, 64, 92),
            PanelBack = C(11, 19, 32), TileBack = C(22, 36, 58), TileBorder = C(42, 62, 94), TextMain = C(235, 241, 248), TextDim = C(140, 160, 186),
            Down = C(46, 214, 140), Up = C(255, 170, 80)
        };

        public static Palette[] Presets => new[] { Light(), Dark(), Night() };

        public static string ToHex(Color c) => $"#{c.R:X2}{c.G:X2}{c.B:X2}";

        public static bool TryHex(string s, out Color c)
        {
            c = Color.Empty;
            s = (s ?? "").Trim().TrimStart('#');
            if (s.Length != 6 || !int.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var v)) return false;
            c = Color.FromArgb(v >> 16 & 255, v >> 8 & 255, v & 255);
            return true;
        }
    }

    /// <summary>Control que aplica el tema por su cuenta (p. ej. el panel principal).</summary>
    public interface IThemed { void ApplyTheme(); }

    public static partial class Theme
    {
        public static Palette Current { get; private set; } = Palette.Light();
        public static event Action Changed;

        public static bool IsDark => Current.IsDark;
        public static Color Surface => Current.Surface;
        public static Color Fore => Current.Fore;
        public static Color Back => Current.Back;
        public static Color Muted => Current.Muted;
        public static Color Accent => Current.Accent;
        public static Color Border => Current.Border;
        public static Color ButtonBack => Blend(Current.Surface, Current.Fore, IsDark ? 0.10 : 0.04);

        public static Color Blend(Color a, Color b, double t)
        {
            t = Math.Max(0, Math.Min(1, t));
            return Color.FromArgb((int)(a.R + (b.R - a.R) * t), (int)(a.G + (b.G - a.G) * t), (int)(a.B + (b.B - a.B) * t));
        }

        /// <summary>Carga la paleta guardada en los ajustes (o la clara por defecto).</summary>
        public static void LoadFromSettings()
        {
            var s = Settings.Current;
            var p = Palette.Presets.FirstOrDefault(x => x.Name == s.ThemePreset) ?? Palette.Light();
            foreach (var kv in s.ThemeColors)
                if (Palette.TryHex(kv.Value, out var c)) p.Set(kv.Key, c);
            if (s.ThemeColors.Count > 0) p.Name = s.ThemePreset + " (personalizado)";
            Current = p;
            ToolStripManager.Renderer = new ThemedRenderer();
        }

        /// <summary>Cambia la paleta, la aplica a todas las ventanas abiertas y opcionalmente la guarda.</summary>
        public static void SetPalette(Palette p, string preset, Dictionary<string, string> custom, bool save)
        {
            Current = p;
            foreach (Form f in Application.OpenForms.Cast<Form>().ToList()) Apply(f);
            if (save)
            {
                Settings.Current.ThemePreset = preset;
                Settings.Current.ThemeColors = custom ?? new Dictionary<string, string>();
                Settings.Current.Save();
            }
            Changed?.Invoke();
        }

        /// <summary>Aplica la paleta actual a un control y todos sus hijos.</summary>
        public static void Apply(Control c)
        {
            c.SuspendLayout();
            try { ApplyOne(c); }
            finally { c.ResumeLayout(); }
            c.Invalidate(true);
        }

        private static void ApplyOne(Control c)
        {
            if (c.Tag as string == "swatch" || c is TerminalControl) return;
            if (c is IThemed t) { t.ApplyTheme(); return; }
            var dark = IsDark;
            bool keepFore = c.Tag as string == "semantic";
            switch (c)
            {
                case Form f:
                    f.BackColor = Surface; f.ForeColor = Fore;
                    if (f.IsHandleCreated) TitleBar(f); else f.HandleCreated += (s, e) => TitleBar(f);
                    break;
                case RichTextBox rtb:
                    rtb.BackColor = Back;
                    if (rtb.TextLength == 0) rtb.ForeColor = Fore;
                    Native(rtb, ctl => SetWindowTheme(ctl.Handle, dark ? "DarkMode_Explorer" : "Explorer", null));
                    break;
                case TextBox tb:
                    if (!keepFore) tb.ForeColor = Fore;
                    if (tb.Tag as string != "filter") tb.BackColor = tb.ReadOnly && !tb.Multiline ? Surface : Back;
                    Native(tb, ctl => SetWindowTheme(ctl.Handle, dark ? "DarkMode_Explorer" : "Explorer", null));
                    break;
                case ListView lv:
                    lv.BackColor = Back; lv.ForeColor = Fore; lv.GridLines = !dark;
                    Native(lv, ctl =>
                    {
                        SetWindowTheme(ctl.Handle, dark ? "DarkMode_Explorer" : "Explorer", null);
                        var header = SendMessage(ctl.Handle, 0x101F /* LVM_GETHEADER */, IntPtr.Zero, IntPtr.Zero);
                        if (header != IntPtr.Zero)
                        {
                            if (dark) SetWindowTheme(header, "DarkMode_ItemsView", null); else SetWindowTheme(header, null, null);
                            InvalidateRect(header, IntPtr.Zero, true);
                        }
                    });
                    break;
                case TreeView tv:
                    tv.BackColor = Back; tv.ForeColor = Fore; tv.LineColor = Muted;
                    Native(tv, ctl => SetWindowTheme(ctl.Handle, dark ? "DarkMode_Explorer" : "Explorer", null));
                    break;
                case ComboBox cb:
                    cb.BackColor = Back; cb.ForeColor = Fore;
                    cb.FlatStyle = dark ? FlatStyle.Flat : FlatStyle.Standard;
                    break;
                case NumericUpDown nud:
                    nud.BackColor = Back; nud.ForeColor = Fore;
                    break;
                case Button b:
                    if (dark)
                    {
                        b.FlatStyle = FlatStyle.Flat;
                        b.UseVisualStyleBackColor = false;
                        b.BackColor = ButtonBack;
                        b.ForeColor = Fore;
                        b.FlatAppearance.BorderColor = Border;
                        b.FlatAppearance.MouseOverBackColor = Blend(ButtonBack, Accent, 0.25);
                        b.FlatAppearance.MouseDownBackColor = Blend(ButtonBack, Accent, 0.45);
                    }
                    else
                    {
                        b.FlatStyle = FlatStyle.Standard;
                        b.BackColor = SystemColors.Control;
                        b.ForeColor = SystemColors.ControlText;
                        b.UseVisualStyleBackColor = true;
                    }
                    break;
                case ToolStrip ts:
                    ts.BackColor = Surface; ts.ForeColor = Fore;
                    foreach (ToolStripItem it in ts.Items) if (it.Tag as string != "semantic") it.ForeColor = Fore;
                    break;
                case Graph g:
                    g.Invalidate();
                    break;
                case TabPage tp:
                    tp.UseVisualStyleBackColor = false;
                    tp.BackColor = Surface; tp.ForeColor = Fore;
                    break;
                default:
                    c.BackColor = c is Label || c is CheckBox || c is RadioButton ? Color.Transparent : Surface;
                    if (c is Label || c is CheckBox || c is RadioButton || c is GroupBox || c is UserControl || c is Panel || c is SplitContainer)
                        if (!keepFore) c.ForeColor = Fore;
                    break;
            }
            if (c.ContextMenuStrip != null) Apply(c.ContextMenuStrip);
            foreach (Control child in c.Controls) ApplyOne(child);
        }

        private static void Native(Control c, Action<Control> a)
        {
            if (c.IsHandleCreated) { try { a(c); } catch { } }
            else
            {
                EventHandler h = null;
                h = (s, e) => { c.HandleCreated -= h; try { a(c); } catch { } };
                c.HandleCreated += h;
            }
        }

        private static void TitleBar(Form f)
        {
            try
            {
                int on = IsDark ? 1 : 0;
                if (DwmSetWindowAttribute(f.Handle, 20, ref on, 4) != 0) DwmSetWindowAttribute(f.Handle, 19, ref on, 4);
                SetWindowPos(f.Handle, IntPtr.Zero, 0, 0, 0, 0, 0x0027); // NOSIZE|NOMOVE|NOZORDER|FRAMECHANGED
            }
            catch { }
        }

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hWnd, string app, string idList);
        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr w, IntPtr l);
        [DllImport("user32.dll")]
        private static extern bool InvalidateRect(IntPtr hWnd, IntPtr rect, bool erase);
        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
        [DllImport("user32.dll")]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    }

    /// <summary>Pestañas dibujadas con los colores del tema (la TabControl nativa no admite modo oscuro).</summary>
    public sealed class ThemedTabControl : TabControl
    {
        public ThemedTabControl()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Theme.Surface);
            if (TabCount == 0) return;
            var page = DisplayRectangle;
            page.Inflate(1, 1);
            using (var border = new Pen(Theme.Border))
                g.DrawRectangle(border, page.X - 1, page.Y - 1, page.Width + 1, page.Height + 1);
            for (int i = 0; i < TabCount; i++)
            {
                var r = GetTabRect(i);
                bool sel = i == SelectedIndex;
                var back = sel ? Theme.Back : Theme.Surface;
                using (var b = new SolidBrush(back)) g.FillRectangle(b, r);
                if (sel)
                    using (var acc = new SolidBrush(Theme.Accent)) g.FillRectangle(acc, r.X, r.Y, r.Width, Theme.S(3));
                using (var border = new Pen(Theme.Border)) g.DrawRectangle(border, r.X, r.Y, r.Width - 1, r.Height);
                TextRenderer.DrawText(g, TabPages[i].Text, Font, r, sel ? Theme.Fore : Theme.Muted,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis);
            }
        }
    }

    /// <summary>Menús contextuales y barra de estado con los colores del tema.</summary>
    public sealed class ThemedRenderer : ToolStripProfessionalRenderer
    {
        public ThemedRenderer() : base(new ThemedColors()) { RoundedEdges = false; }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            e.TextColor = !e.Item.Enabled ? Theme.Muted : e.Item.Tag as string == "semantic" ? e.Item.ForeColor : Theme.Fore;
            base.OnRenderItemText(e);
        }

        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = Theme.Fore;
            base.OnRenderArrow(e);
        }

        private sealed class ThemedColors : ProfessionalColorTable
        {
            public ThemedColors() { UseSystemColors = false; }
            private static Color Sel => Theme.Blend(Theme.Surface, Theme.Accent, 0.30);
            public override Color MenuItemSelected => Sel;
            public override Color MenuItemSelectedGradientBegin => Sel;
            public override Color MenuItemSelectedGradientEnd => Sel;
            public override Color MenuItemBorder => Theme.Accent;
            public override Color MenuItemPressedGradientBegin => Sel;
            public override Color MenuItemPressedGradientEnd => Sel;
            public override Color MenuBorder => Theme.Border;
            public override Color ToolStripDropDownBackground => Theme.Surface;
            public override Color ImageMarginGradientBegin => Theme.Surface;
            public override Color ImageMarginGradientMiddle => Theme.Surface;
            public override Color ImageMarginGradientEnd => Theme.Surface;
            public override Color SeparatorDark => Theme.Border;
            public override Color SeparatorLight => Theme.Border;
            public override Color StatusStripGradientBegin => Theme.Surface;
            public override Color StatusStripGradientEnd => Theme.Surface;
            public override Color ToolStripGradientBegin => Theme.Surface;
            public override Color ToolStripGradientMiddle => Theme.Surface;
            public override Color ToolStripGradientEnd => Theme.Surface;
            public override Color ToolStripBorder => Theme.Border;
            public override Color ButtonSelectedHighlight => Sel;
            public override Color ButtonSelectedGradientBegin => Sel;
            public override Color ButtonSelectedGradientMiddle => Sel;
            public override Color ButtonSelectedGradientEnd => Sel;
            public override Color ButtonSelectedBorder => Theme.Accent;
            public override Color ButtonPressedGradientBegin => Sel;
            public override Color ButtonPressedGradientMiddle => Sel;
            public override Color ButtonPressedGradientEnd => Sel;
            public override Color ButtonPressedBorder => Theme.Accent;
            public override Color CheckBackground => Sel;
            public override Color CheckSelectedBackground => Sel;
        }
    }
}
