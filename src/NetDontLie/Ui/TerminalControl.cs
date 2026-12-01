using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Drawing;
using System.Text;
using System.Windows.Forms;

namespace NetDontLie.Ui
{
    /// <summary>
    /// Terminal compatible con xterm/VT100 (subconjunto amplio): colores 16/256/24 bits, negrita, subrayado, inverso,
    /// movimiento del cursor, borrados, región de desplazamiento, pantalla alternativa (top, nano, mc), juego de
    /// caracteres de dibujo de líneas, historial con la rueda del ratón, selección que copia y clic derecho que pega
    /// (como PuTTY). Los datos se reciben con Feed() desde cualquier hilo y se procesan en el hilo de la interfaz.
    /// </summary>
    public sealed class TerminalControl : Control
    {
        public event Action<byte[]> Output;          // teclas y respuestas hacia el equipo remoto
        public event Action<int, int> SizeChanged2;  // columnas, filas
        public event Action<string> TitleChanged;

        public int Cols { get; private set; } = 80;
        public int Rows { get; private set; } = 24;
        public bool LocalEcho { get; set; }
        public byte[] EnterSequence { get; set; } = { 13 };
        public bool BackspaceIsDel { get; set; } = true;

        private struct Cell
        {
            public char Ch;
            public int Fg, Bg;   // -1 = por defecto; 0..255 paleta; >= 0x1000000 = RGB | 0x1000000
            public byte Attr;    // 1 negrita, 2 subrayado, 4 inverso, 8 tenue
        }

        private const byte ABold = 1, AUnder = 2, AInverse = 4, ADim = 8;

        private Cell[][] _main, _alt, _screen;
        private readonly List<Cell[]> _scrollback = new List<Cell[]>();
        private const int MaxScrollback = 5000;
        private int _cx, _cy, _savedX, _savedY, _top, _bottom;
        private bool _wrapPending, _autoWrap = true, _appCursor, _cursorVisible = true, _insertMode, _altActive, _lineDrawing, _bracketedPaste;
        private int _fg = -1, _bg = -1;
        private byte _attr;
        private int _savedFg = -1, _savedBg = -1;
        private byte _savedAttr;

        private readonly ConcurrentQueue<byte[]> _incoming = new ConcurrentQueue<byte[]>();
        private readonly Decoder _utf8 = new UTF8Encoding(false).GetDecoder();
        private readonly Timer _pump = new Timer { Interval = 15 };
        private readonly VScrollBar _scroll = new VScrollBar();
        private int _viewOffset; // líneas desplazadas hacia el historial (0 = abajo del todo)

        private Font _font, _bold;
        private int _cw, _ch;

        // Selección en coordenadas absolutas (línea en historial+pantalla, columna)
        private Point? _selStart, _selEnd;
        private bool _selecting;

        // Parser
        private enum St { Ground, Esc, Csi, Osc, Charset, EscHash }
        private St _st = St.Ground;
        private readonly StringBuilder _params = new StringBuilder();
        private readonly StringBuilder _osc = new StringBuilder();
        private char _csiPrivate;

        private static readonly Color DefFg = Color.FromArgb(204, 204, 204), DefBg = Color.FromArgb(12, 12, 12);
        private static readonly Color[] Pal16 =
        {
            Color.FromArgb(12, 12, 12), Color.FromArgb(197, 15, 31), Color.FromArgb(19, 161, 14), Color.FromArgb(193, 156, 0),
            Color.FromArgb(0, 55, 218), Color.FromArgb(136, 23, 152), Color.FromArgb(58, 150, 221), Color.FromArgb(204, 204, 204),
            Color.FromArgb(118, 118, 118), Color.FromArgb(231, 72, 86), Color.FromArgb(22, 198, 12), Color.FromArgb(249, 241, 165),
            Color.FromArgb(59, 120, 255), Color.FromArgb(180, 0, 158), Color.FromArgb(97, 214, 214), Color.FromArgb(242, 242, 242)
        };

        public TerminalControl()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint |
                     ControlStyles.Selectable | ControlStyles.ResizeRedraw, true);
            BackColor = DefBg;
            Cursor = Cursors.IBeam;
            SetFont(new Font("Consolas", 10.5f));
            _scroll.Dock = DockStyle.Right;
            _scroll.Scroll += (s, e) => { _viewOffset = _scroll.Maximum - _scroll.LargeChange + 1 - _scroll.Value; Invalidate(); };
            Controls.Add(_scroll);
            _main = NewScreen(Rows, Cols);
            _alt = NewScreen(Rows, Cols);
            _screen = _main;
            _top = 0; _bottom = Rows - 1;
            _pump.Tick += (s, e) => Pump();
            _pump.Start();
            UpdateScroll();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) { _pump.Dispose(); _font?.Dispose(); _bold?.Dispose(); }
            base.Dispose(disposing);
        }

        public void SetFont(Font f)
        {
            _font = f;
            _bold = new Font(f, FontStyle.Bold);
            var sz = TextRenderer.MeasureText("WWWWWWWWWW", f, Size.Empty, TextFormatFlags.NoPadding);
            _cw = Math.Max(1, sz.Width / 10);
            _ch = Math.Max(1, sz.Height);
            OnResize(EventArgs.Empty);
        }

        private Cell Blank => new Cell { Ch = ' ', Fg = _fg, Bg = _bg };
        private static Cell Empty => new Cell { Ch = ' ', Fg = -1, Bg = -1 };

        private static Cell[][] NewScreen(int rows, int cols)
        {
            var s = new Cell[rows][];
            for (int i = 0; i < rows; i++) s[i] = NewLine(cols);
            return s;
        }

        private static Cell[] NewLine(int cols)
        {
            var l = new Cell[cols];
            for (int i = 0; i < cols; i++) l[i] = Empty;
            return l;
        }

        // ------------------------------------------------------------ entrada de datos

        /// <summary>Recibe datos del equipo remoto (seguro desde cualquier hilo).</summary>
        public void Feed(byte[] data, int offset = 0, int count = -1)
        {
            if (count < 0) count = data.Length - offset;
            if (count <= 0) return;
            var copy = new byte[count];
            Buffer.BlockCopy(data, offset, copy, 0, count);
            _incoming.Enqueue(copy);
        }

        /// <summary>Escribe texto local (mensajes de estado) en la terminal.</summary>
        public void WriteLocal(string text) => Feed(Encoding.UTF8.GetBytes(text.Replace("\n", "\r\n")));

        private void Pump()
        {
            if (_incoming.IsEmpty) return;
            var chars = new char[8192];
            int budget = 512 * 1024;
            while (budget > 0 && _incoming.TryDequeue(out var b))
            {
                budget -= b.Length;
                var n = _utf8.GetChars(b, 0, b.Length, chars.Length >= b.Length ? chars : (chars = new char[b.Length]), 0);
                for (int i = 0; i < n; i++) Process(chars[i]);
            }
            if (_viewOffset > 0) { } // el usuario está mirando el historial: no saltar
            UpdateScroll();
            Invalidate();
        }

        private void Send(byte[] b)
        {
            if (b.Length == 0) return;
            if (_viewOffset != 0) { _viewOffset = 0; UpdateScroll(); Invalidate(); }
            Output?.Invoke(b);
            if (LocalEcho) Feed(b);
        }

        private void Send(string s) => Send(Encoding.UTF8.GetBytes(s));

        public void SendText(string s) => Send(s);

        /// <summary>Pega texto (los saltos de línea se envían como Enter).</summary>
        public void Paste(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            text = text.Replace("\r\n", "\r").Replace("\n", "\r");
            var enter = Encoding.ASCII.GetString(EnterSequence);
            if (enter != "\r") text = text.Replace("\r", enter);
            if (_bracketedPaste) text = "\x1b[200~" + text + "\x1b[201~";
            Send(text);
        }

        // ------------------------------------------------------------ parser

        private void Process(char c)
        {
            switch (_st)
            {
                case St.Ground:
                    if (c == '\x1b') { _st = St.Esc; return; }
                    if (c < 0x20 || c == 0x7f) { Control(c); return; }
                    Print(c);
                    return;
                case St.Esc:
                    _st = St.Ground;
                    switch (c)
                    {
                        case '[': _st = St.Csi; _params.Clear(); _csiPrivate = '\0'; return;
                        case ']': _st = St.Osc; _osc.Clear(); return;
                        case '(': case ')': case '*': case '+': _st = St.Charset; _charsetTarget = c; return;
                        case '#': _st = St.EscHash; return;
                        case '7': SaveCursor(); return;
                        case '8': RestoreCursor(); return;
                        case 'D': LineFeed(); return;
                        case 'E': _cx = 0; LineFeed(); return;
                        case 'M': ReverseIndex(); return;
                        case 'c': Reset(); return;
                        case '=': case '>': return; // modo de teclado numérico
                        case '\\': return;
                        default: return;
                    }
                case St.Charset:
                    if (_charsetTarget == '(') _lineDrawing = c == '0';
                    _st = St.Ground;
                    return;
                case St.EscHash:
                    if (c == '8') // DECALN: llenar con E
                        for (int y = 0; y < Rows; y++) for (int x = 0; x < Cols; x++) _screen[y][x] = new Cell { Ch = 'E', Fg = -1, Bg = -1 };
                    _st = St.Ground;
                    return;
                case St.Osc:
                    if (c == '\x07') { EndOsc(); return; }
                    if (c == '\x1b') { EndOsc(); _st = St.Esc; return; }
                    if (_osc.Length < 2048) _osc.Append(c);
                    return;
                case St.Csi:
                    if (c >= '0' && c <= '9' || c == ';' || c == ':') { _params.Append(c); return; }
                    if (c == '?' || c == '>' || c == '<' || c == '=') { _csiPrivate = c; return; }
                    if (c == ' ' || c == '"' || c == '\'' || c == '$' || c == '!') { return; } // intermedios: se ignoran
                    if (c < 0x20) { Control(c); return; }
                    _st = St.Ground;
                    Csi(c);
                    return;
            }
        }

        private char _charsetTarget;

        private void EndOsc()
        {
            _st = St.Ground;
            var s = _osc.ToString();
            var i = s.IndexOf(';');
            if (i > 0 && (s.StartsWith("0;") || s.StartsWith("2;"))) TitleChanged?.Invoke(s.Substring(i + 1));
        }

        private void Control(char c)
        {
            switch (c)
            {
                case '\r': _cx = 0; _wrapPending = false; break;
                case '\n': case '\v': case '\f': LineFeed(); break;
                case '\b': if (_cx > 0) _cx--; _wrapPending = false; break;
                case '\t':
                    _cx = Math.Min(Cols - 1, (_cx / 8 + 1) * 8);
                    break;
                case '\x07': break; // timbre
                case '\x0e': _lineDrawing = true; break;  // SO
                case '\x0f': _lineDrawing = false; break; // SI
            }
        }

        private static readonly Dictionary<char, char> LineChars = new Dictionary<char, char>
        {
            ['j'] = '┘', ['k'] = '┐', ['l'] = '┌', ['m'] = '└', ['n'] = '┼', ['q'] = '─', ['t'] = '├', ['u'] = '┤',
            ['v'] = '┴', ['w'] = '┬', ['x'] = '│', ['a'] = '▒', ['`'] = '◆', ['f'] = '°', ['g'] = '±', ['y'] = '≤',
            ['z'] = '≥', ['~'] = '·', ['o'] = '⎺', ['s'] = '⎽', ['0'] = '█', ['h'] = '░'
        };

        private void Print(char c)
        {
            if (_lineDrawing && LineChars.TryGetValue(c, out var lc)) c = lc;
            if (_wrapPending)
            {
                _wrapPending = false;
                if (_autoWrap) { _cx = 0; LineFeed(); }
            }
            var line = _screen[_cy];
            if (_insertMode)
            {
                for (int x = Cols - 1; x > _cx; x--) line[x] = line[x - 1];
            }
            line[_cx] = new Cell { Ch = c, Fg = _fg, Bg = _bg, Attr = _attr };
            if (_cx == Cols - 1) _wrapPending = true;
            else _cx++;
        }

        private void LineFeed()
        {
            _wrapPending = false;
            if (_cy == _bottom) ScrollUp(1);
            else if (_cy < Rows - 1) _cy++;
        }

        private void ReverseIndex()
        {
            if (_cy == _top) ScrollDown(1);
            else if (_cy > 0) _cy--;
        }

        private void ScrollUp(int n)
        {
            for (int k = 0; k < n; k++)
            {
                var gone = _screen[_top];
                if (!_altActive && _top == 0)
                {
                    _scrollback.Add(gone);
                    if (_scrollback.Count > MaxScrollback) _scrollback.RemoveAt(0);
                    else if (_viewOffset > 0) _viewOffset++; // mantener la vista si se está leyendo el historial
                }
                for (int y = _top; y < _bottom; y++) _screen[y] = _screen[y + 1];
                _screen[_bottom] = BlankLine();
            }
        }

        private void ScrollDown(int n)
        {
            for (int k = 0; k < n; k++)
            {
                for (int y = _bottom; y > _top; y--) _screen[y] = _screen[y - 1];
                _screen[_top] = BlankLine();
            }
        }

        private Cell[] BlankLine()
        {
            var l = new Cell[Cols];
            var b = Blank;
            for (int i = 0; i < Cols; i++) l[i] = b;
            return l;
        }

        private int[] Params(int defaultValue = 0)
        {
            var parts = _params.ToString().Split(';');
            var r = new int[parts.Length];
            for (int i = 0; i < parts.Length; i++)
            {
                var p = parts[i];
                var colon = p.IndexOf(':');
                if (colon >= 0) p = p.Substring(0, colon);
                r[i] = int.TryParse(p, out var v) ? v : defaultValue;
            }
            return r;
        }

        private int P(int[] p, int i, int def) => i < p.Length && p[i] > 0 ? p[i] : def;

        private void Csi(char f)
        {
            var p = Params();
            if (_csiPrivate == '?') { PrivateMode(f, p); return; }
            if (_csiPrivate == '>' || _csiPrivate == '=')
            {
                if (f == 'c') Send("\x1b[>0;10;0c");
                return;
            }
            _wrapPending = false;
            switch (f)
            {
                case 'A': _cy = Math.Max(_cy < _top ? 0 : _top, _cy - P(p, 0, 1)); break;
                case 'B': _cy = Math.Min(_cy > _bottom ? Rows - 1 : _bottom, _cy + P(p, 0, 1)); break;
                case 'C': case 'a': _cx = Math.Min(Cols - 1, _cx + P(p, 0, 1)); break;
                case 'D': _cx = Math.Max(0, _cx - P(p, 0, 1)); break;
                case 'E': _cx = 0; _cy = Math.Min(Rows - 1, _cy + P(p, 0, 1)); break;
                case 'F': _cx = 0; _cy = Math.Max(0, _cy - P(p, 0, 1)); break;
                case 'G': case '`': _cx = Clamp(P(p, 0, 1) - 1, 0, Cols - 1); break;
                case 'd': _cy = Clamp(P(p, 0, 1) - 1, 0, Rows - 1); break;
                case 'H': case 'f':
                    _cy = Clamp(P(p, 0, 1) - 1, 0, Rows - 1);
                    _cx = Clamp(P(p, 1, 1) - 1, 0, Cols - 1);
                    break;
                case 'J': EraseDisplay(p.Length > 0 ? p[0] : 0); break;
                case 'K': EraseLine(p.Length > 0 ? p[0] : 0); break;
                case 'L': if (_cy >= _top && _cy <= _bottom) { var t = _top; _top = _cy; ScrollDown(P(p, 0, 1)); _top = t; } break;
                case 'M': if (_cy >= _top && _cy <= _bottom) { var t = _top; _top = _cy; ScrollUp2(P(p, 0, 1)); _top = t; } break;
                case 'P':
                {
                    var n = Math.Min(P(p, 0, 1), Cols - _cx);
                    var line = _screen[_cy];
                    for (int x = _cx; x < Cols; x++) line[x] = x + n < Cols ? line[x + n] : Blank;
                    break;
                }
                case '@':
                {
                    var n = Math.Min(P(p, 0, 1), Cols - _cx);
                    var line = _screen[_cy];
                    for (int x = Cols - 1; x >= _cx; x--) line[x] = x - n >= _cx ? line[x - n] : Blank;
                    break;
                }
                case 'X':
                {
                    var n = P(p, 0, 1);
                    for (int x = _cx; x < Math.Min(Cols, _cx + n); x++) _screen[_cy][x] = Blank;
                    break;
                }
                case 'S': ScrollUp2(P(p, 0, 1)); break;
                case 'T': ScrollDown(P(p, 0, 1)); break;
                case 'm': Sgr(p); break;
                case 'r':
                {
                    var t = P(p, 0, 1) - 1;
                    var b = P(p, 1, Rows) - 1;
                    if (t < b && b < Rows) { _top = t; _bottom = b; }
                    else { _top = 0; _bottom = Rows - 1; }
                    _cx = 0; _cy = 0;
                    break;
                }
                case 's': SaveCursor(); break;
                case 'u': RestoreCursor(); break;
                case 'h': if (p.Length > 0 && p[0] == 4) _insertMode = true; break;
                case 'l': if (p.Length > 0 && p[0] == 4) _insertMode = false; break;
                case 'n':
                    if (p.Length > 0 && p[0] == 6) Send($"\x1b[{_cy + 1};{_cx + 1}R");
                    else if (p.Length > 0 && p[0] == 5) Send("\x1b[0n");
                    break;
                case 'c': Send("\x1b[?1;2c"); break;
                case 't':
                    if (p.Length > 0 && p[0] == 18) Send($"\x1b[8;{Rows};{Cols}t");
                    break;
            }
        }

        /// <summary>Desplaza hacia arriba la región sin guardar en el historial (borrado de líneas).</summary>
        private void ScrollUp2(int n)
        {
            for (int k = 0; k < n; k++)
            {
                for (int y = _top; y < _bottom; y++) _screen[y] = _screen[y + 1];
                _screen[_bottom] = BlankLine();
            }
        }

        private static int Clamp(int v, int a, int b) => v < a ? a : v > b ? b : v;

        private void PrivateMode(char f, int[] p)
        {
            if (f != 'h' && f != 'l') return;
            var on = f == 'h';
            foreach (var m in p)
            {
                switch (m)
                {
                    case 1: _appCursor = on; break;
                    case 7: _autoWrap = on; break;
                    case 25: _cursorVisible = on; break;
                    case 47: case 1047: SwitchAlt(on, false); break;
                    case 1049: SwitchAlt(on, true); break;
                    case 2004: _bracketedPaste = on; break;
                }
            }
        }

        private void SwitchAlt(bool on, bool saveCursor)
        {
            if (on == _altActive) return;
            if (on)
            {
                if (saveCursor) SaveCursor();
                _alt = NewScreen(Rows, Cols);
                _screen = _alt;
                _altActive = true;
            }
            else
            {
                _screen = _main;
                _altActive = false;
                if (saveCursor) RestoreCursor();
            }
            _top = 0; _bottom = Rows - 1;
        }

        private void SaveCursor() { _savedX = _cx; _savedY = _cy; _savedFg = _fg; _savedBg = _bg; _savedAttr = _attr; }
        private void RestoreCursor()
        {
            _cx = Clamp(_savedX, 0, Cols - 1); _cy = Clamp(_savedY, 0, Rows - 1);
            _fg = _savedFg; _bg = _savedBg; _attr = _savedAttr; _wrapPending = false;
        }

        private void Reset()
        {
            _fg = _bg = -1; _attr = 0; _cx = _cy = 0; _top = 0; _bottom = Rows - 1;
            _autoWrap = true; _appCursor = false; _cursorVisible = true; _insertMode = false; _lineDrawing = false;
            _screen = _main; _altActive = false;
            for (int y = 0; y < Rows; y++) _screen[y] = NewLine(Cols);
        }

        private void EraseDisplay(int mode)
        {
            switch (mode)
            {
                case 0:
                    EraseLine(0);
                    for (int y = _cy + 1; y < Rows; y++) _screen[y] = BlankLine();
                    break;
                case 1:
                    EraseLine(1);
                    for (int y = 0; y < _cy; y++) _screen[y] = BlankLine();
                    break;
                case 2:
                case 3:
                    if (mode == 2 && !_altActive)
                    {
                        // Como xterm: lo que había en pantalla pasa al historial antes de borrar (útil tras "clear")
                        int last = Rows - 1;
                        while (last >= 0 && IsBlank(_screen[last])) last--;
                        for (int y = 0; y <= last; y++) { _scrollback.Add(_screen[y]); }
                        while (_scrollback.Count > MaxScrollback) _scrollback.RemoveAt(0);
                    }
                    if (mode == 3) _scrollback.Clear();
                    for (int y = 0; y < Rows; y++) _screen[y] = BlankLine();
                    break;
            }
        }

        private static bool IsBlank(Cell[] l)
        {
            foreach (var c in l) if (c.Ch != ' ' || c.Bg != -1) return false;
            return true;
        }

        private void EraseLine(int mode)
        {
            var line = _screen[_cy];
            int a = mode == 0 ? _cx : 0, b = mode == 1 ? _cx : Cols - 1;
            for (int x = a; x <= b && x < Cols; x++) line[x] = Blank;
        }

        private void Sgr(int[] p)
        {
            var raw = _params.ToString();
            if (raw.Length == 0) { _fg = _bg = -1; _attr = 0; return; }
            for (int i = 0; i < p.Length; i++)
            {
                var v = p[i];
                if (v == 0) { _fg = _bg = -1; _attr = 0; }
                else if (v == 1) _attr |= ABold;
                else if (v == 2) _attr |= ADim;
                else if (v == 4) _attr |= AUnder;
                else if (v == 7) _attr |= AInverse;
                else if (v == 22) _attr &= unchecked((byte)~(ABold | ADim));
                else if (v == 24) _attr &= unchecked((byte)~AUnder);
                else if (v == 27) _attr &= unchecked((byte)~AInverse);
                else if (v >= 30 && v <= 37) _fg = v - 30;
                else if (v == 39) _fg = -1;
                else if (v >= 40 && v <= 47) _bg = v - 40;
                else if (v == 49) _bg = -1;
                else if (v >= 90 && v <= 97) _fg = v - 90 + 8;
                else if (v >= 100 && v <= 107) _bg = v - 100 + 8;
                else if (v == 38 || v == 48)
                {
                    int color = -1;
                    if (i + 2 < p.Length && p[i + 1] == 5) { color = Clamp(p[i + 2], 0, 255); i += 2; }
                    else if (i + 4 < p.Length && p[i + 1] == 2)
                    {
                        color = 0x1000000 | (Clamp(p[i + 2], 0, 255) << 16) | (Clamp(p[i + 3], 0, 255) << 8) | Clamp(p[i + 4], 0, 255);
                        i += 4;
                    }
                    if (v == 38) _fg = color; else _bg = color;
                }
            }
        }

        private static Color ColorOf(int c, bool fg)
        {
            if (c < 0) return fg ? DefFg : DefBg;
            if (c >= 0x1000000) return Color.FromArgb((c >> 16) & 255, (c >> 8) & 255, c & 255);
            if (c < 16) return Pal16[c];
            if (c < 232)
            {
                c -= 16;
                int r = c / 36, g = c / 6 % 6, b = c % 6;
                int L(int x) => x == 0 ? 0 : 55 + x * 40;
                return Color.FromArgb(L(r), L(g), L(b));
            }
            var gray = 8 + (c - 232) * 10;
            return Color.FromArgb(gray, gray, gray);
        }

        // ------------------------------------------------------------ tamaño

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_cw == 0 || _main == null) return;
            var w = Math.Max(1, (ClientSize.Width - _scroll.Width - 4) / _cw);
            var h = Math.Max(1, (ClientSize.Height - 4) / _ch);
            if (w == Cols && h == Rows) return;
            ResizeBuffer(w, h);
            SizeChanged2?.Invoke(Cols, Rows);
            UpdateScroll();
            Invalidate();
        }

        private void ResizeBuffer(int cols, int rows)
        {
            Cell[][] Resize(Cell[][] src, bool keepBottom)
            {
                var dst = NewScreen(rows, cols);
                // Si hay menos filas, las de arriba van al historial (pantalla principal) para no perder el cursor
                int shift = 0;
                if (keepBottom && rows < Rows)
                {
                    int used = _cy + 1;
                    shift = Math.Max(0, used - rows);
                    for (int y = 0; y < shift; y++) _scrollback.Add(src[y]);
                }
                for (int y = 0; y < rows && y + shift < src.Length; y++)
                    for (int x = 0; x < cols && x < src[y + shift].Length; x++)
                        dst[y][x] = src[y + shift][x];
                return dst;
            }
            int oldCy = _cy;
            _main = Resize(_main, !_altActive);
            var shiftMain = (!_altActive && rows < Rows) ? Math.Max(0, oldCy + 1 - rows) : 0;
            _alt = Resize(_alt, false);
            _screen = _altActive ? _alt : _main;
            Cols = cols; Rows = rows;
            _top = 0; _bottom = rows - 1;
            _cy = Clamp(oldCy - shiftMain, 0, rows - 1);
            _cx = Clamp(_cx, 0, cols - 1);
            _wrapPending = false;
            // Ajustar líneas del historial al nuevo ancho al pintar (se recortan o se rellenan)
        }

        private void UpdateScroll()
        {
            var total = _scrollback.Count + Rows;
            _viewOffset = Clamp(_viewOffset, 0, _scrollback.Count);
            _scroll.Minimum = 0;
            _scroll.LargeChange = Rows;
            _scroll.SmallChange = 1;
            _scroll.Maximum = total - 1;
            _scroll.Value = Clamp(_scrollback.Count - _viewOffset, 0, Math.Max(0, total - Rows));
        }

        // ------------------------------------------------------------ pintado

        /// <summary>Línea absoluta (0 = la más antigua del historial).</summary>
        private Cell[] LineAt(int abs)
        {
            if (abs < 0) return null;
            if (abs < _scrollback.Count) return _scrollback[abs];
            var y = abs - _scrollback.Count;
            return y < Rows ? _screen[y] : null;
        }

        private int FirstVisible => _scrollback.Count - _viewOffset;

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(DefBg);
            var first = FirstVisible;
            var flags = TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine | TextFormatFlags.PreserveGraphicsClipping;
            NormalizeSel(out var s0, out var s1);
            for (int row = 0; row < Rows; row++)
            {
                var line = LineAt(first + row);
                if (line == null) continue;
                int absLine = first + row;
                int y = 2 + row * _ch;
                int x = 0;
                while (x < Cols)
                {
                    var c = x < line.Length ? line[x] : Empty;
                    bool sel = InSel(absLine, x, s0, s1);
                    int start = x;
                    var sb = new StringBuilder();
                    while (x < Cols)
                    {
                        var d = x < line.Length ? line[x] : Empty;
                        if (d.Fg != c.Fg || d.Bg != c.Bg || d.Attr != c.Attr || InSel(absLine, x, s0, s1) != sel) break;
                        sb.Append(d.Ch == '\0' ? ' ' : d.Ch);
                        x++;
                    }
                    var fg = ColorOf(c.Fg >= 0 && c.Fg < 8 && (c.Attr & ABold) != 0 ? c.Fg + 8 : c.Fg, true);
                    var bg = ColorOf(c.Bg, false);
                    if ((c.Attr & AInverse) != 0) { var t = fg; fg = bg; bg = t; }
                    if ((c.Attr & ADim) != 0) fg = Theme.Blend(fg, bg, 0.4);
                    if (sel) { bg = Color.FromArgb(38, 79, 120); fg = Color.White; }
                    var rect = new Rectangle(2 + start * _cw, y, (x - start) * _cw, _ch);
                    if (bg != DefBg) using (var b = new SolidBrush(bg)) g.FillRectangle(b, rect);
                    var text = sb.ToString();
                    if (text.Trim().Length > 0)
                    {
                        // Carácter a carácter si hay símbolos de anchura variable (bordes, bloques) para no desalinear
                        if (NeedsCellDraw(text))
                            for (int i = 0; i < text.Length; i++)
                                TextRenderer.DrawText(g, text[i].ToString(), (c.Attr & ABold) != 0 ? _bold : _font,
                                    new Rectangle(rect.X + i * _cw, y, _cw * 2, _ch), fg, flags);
                        else
                            TextRenderer.DrawText(g, text, (c.Attr & ABold) != 0 ? _bold : _font, new Point(rect.X, y), fg, flags);
                    }
                    if ((c.Attr & AUnder) != 0) using (var pen = new Pen(fg)) g.DrawLine(pen, rect.X, y + _ch - 1, rect.Right, y + _ch - 1);
                }
            }
            // Cursor
            if (_cursorVisible && _viewOffset == 0)
            {
                var r = new Rectangle(2 + _cx * _cw, 2 + _cy * _ch, _cw, _ch);
                if (Focused)
                {
                    using (var b = new SolidBrush(Color.FromArgb(200, 220, 220, 220))) g.FillRectangle(b, r);
                    var cell = _screen[_cy][_cx];
                    if (cell.Ch != ' ') TextRenderer.DrawText(g, cell.Ch.ToString(), _font, r.Location, DefBg, flags);
                }
                else using (var pen = new Pen(Color.FromArgb(200, 200, 200))) g.DrawRectangle(pen, r.X, r.Y, r.Width - 1, r.Height - 1);
            }
        }

        private static bool NeedsCellDraw(string s)
        {
            foreach (var ch in s) if (ch > 0x2400) return true;
            return false;
        }

        // ------------------------------------------------------------ teclado

        protected override bool IsInputKey(Keys keyData)
        {
            var k = keyData & Keys.KeyCode;
            if (k == Keys.Tab || k == Keys.Up || k == Keys.Down || k == Keys.Left || k == Keys.Right || k == Keys.Escape) return true;
            return base.IsInputKey(keyData);
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            // Que Alt+letra y F10 no activen el menú de la ventana mientras se escribe en la terminal
            if (keyData == Keys.F10) { Send("\x1b[21~"); return true; }
            // Ctrl+letra va siempre al equipo remoto (Ctrl+C, Ctrl+T…), aunque la ventana tenga un atajo igual.
            // Se exceptúan Ctrl+Mayús+C/V (copiar/pegar en la terminal).
            var key = keyData & Keys.KeyCode;
            var mods = keyData & Keys.Modifiers;
            if (mods == Keys.Control && key >= Keys.A && key <= Keys.Z)
            {
                Send(new[] { (byte)(key - Keys.A + 1) });
                return true;
            }
            return base.ProcessCmdKey(ref msg, keyData);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.Control && e.Shift && e.KeyCode == Keys.C) { CopySelection(); e.SuppressKeyPress = true; return; }
            if (e.Control && e.Shift && e.KeyCode == Keys.V) { PasteClipboard(); e.SuppressKeyPress = true; return; }
            if (e.Shift && e.KeyCode == Keys.Insert) { PasteClipboard(); e.SuppressKeyPress = true; return; }
            if (e.Shift && e.KeyCode == Keys.PageUp) { ScrollView(Rows - 1); e.SuppressKeyPress = true; return; }
            if (e.Shift && e.KeyCode == Keys.PageDown) { ScrollView(-(Rows - 1)); e.SuppressKeyPress = true; return; }
            string seq = null;
            var mod = e.Shift || e.Alt || e.Control ? 1 + (e.Shift ? 1 : 0) + (e.Alt ? 2 : 0) + (e.Control ? 4 : 0) : 0;
            string Arrow(char c) => mod > 0 ? $"\x1b[1;{mod}{c}" : (_appCursor ? "\x1bO" : "\x1b[") + c;
            switch (e.KeyCode)
            {
                case Keys.Up: seq = Arrow('A'); break;
                case Keys.Down: seq = Arrow('B'); break;
                case Keys.Right: seq = Arrow('C'); break;
                case Keys.Left: seq = Arrow('D'); break;
                case Keys.Home: seq = mod > 0 ? $"\x1b[1;{mod}H" : (_appCursor ? "\x1bOH" : "\x1b[H"); break;
                case Keys.End: seq = mod > 0 ? $"\x1b[1;{mod}F" : (_appCursor ? "\x1bOF" : "\x1b[F"); break;
                case Keys.Insert: seq = "\x1b[2~"; break;
                case Keys.Delete: seq = "\x1b[3~"; break;
                case Keys.PageUp: seq = "\x1b[5~"; break;
                case Keys.PageDown: seq = "\x1b[6~"; break;
                case Keys.F1: seq = "\x1bOP"; break;
                case Keys.F2: seq = "\x1bOQ"; break;
                case Keys.F3: seq = "\x1bOR"; break;
                case Keys.F4: seq = "\x1bOS"; break;
                case Keys.F5: seq = "\x1b[15~"; break;
                case Keys.F6: seq = "\x1b[17~"; break;
                case Keys.F7: seq = "\x1b[18~"; break;
                case Keys.F8: seq = "\x1b[19~"; break;
                case Keys.F9: seq = "\x1b[20~"; break;
                case Keys.F11: seq = "\x1b[23~"; break;
                case Keys.F12: seq = "\x1b[24~"; break;
                case Keys.Tab: if (e.Shift) seq = "\x1b[Z"; break;
                case Keys.Space: if (e.Control) { Send(new byte[] { 0 }); e.SuppressKeyPress = true; return; } break;
            }
            if (seq != null) { Send(seq); e.SuppressKeyPress = true; e.Handled = true; }
        }

        protected override void OnKeyPress(KeyPressEventArgs e)
        {
            base.OnKeyPress(e);
            var c = e.KeyChar;
            e.Handled = true;
            if (c == '\r') { Send(EnterSequence); return; }
            if (c == '\b') { Send(new[] { BackspaceIsDel ? (byte)0x7f : (byte)8 }); return; }
            if (ModifierKeys.HasFlag(Keys.Alt) && c >= ' ') { Send("\x1b" + c); return; }
            Send(c.ToString());
        }

        // ------------------------------------------------------------ ratón, selección, portapapeles

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            if (_altActive) { Send(e.Delta > 0 ? Arrow3('A') : Arrow3('B')); return; }
            ScrollView(e.Delta / 120 * 3);
        }

        private string Arrow3(char c) { var a = (_appCursor ? "\x1bO" : "\x1b[") + c; return a + a + a; }

        private void ScrollView(int lines)
        {
            _viewOffset = Clamp(_viewOffset + lines, 0, _scrollback.Count);
            UpdateScroll();
            Invalidate();
        }

        private Point CellAt(Point p)
        {
            var x = Clamp((p.X - 2) / _cw, 0, Cols - 1);
            var y = Clamp((p.Y - 2) / _ch, 0, Rows - 1);
            return new Point(x, FirstVisible + y);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            Focus();
            if (e.Button == MouseButtons.Left)
            {
                if (e.Clicks == 2) { SelectWord(CellAt(e.Location)); return; }
                _selStart = _selEnd = CellAt(e.Location);
                _selecting = true;
                Invalidate();
            }
            else if (e.Button == MouseButtons.Right) PasteClipboard();
            else if (e.Button == MouseButtons.Middle) PasteClipboard();
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (!_selecting) return;
            if (e.Y < 0) ScrollView(1);
            else if (e.Y > Height) ScrollView(-1);
            _selEnd = CellAt(e.Location);
            Invalidate();
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            if (e.Button != MouseButtons.Left || !_selecting) return;
            _selecting = false;
            if (_selStart == _selEnd) { _selStart = _selEnd = null; Invalidate(); return; }
            CopySelection(); // como PuTTY: seleccionar es copiar
        }

        private void SelectWord(Point cell)
        {
            var line = LineAt(cell.Y);
            if (line == null) return;
            bool W(int x) => x >= 0 && x < line.Length && !char.IsWhiteSpace(line[x].Ch);
            if (!W(cell.X)) return;
            int a = cell.X, b = cell.X;
            while (W(a - 1)) a--;
            while (W(b + 1)) b++;
            _selStart = new Point(a, cell.Y);
            _selEnd = new Point(b + 1, cell.Y);
            CopySelection();
            Invalidate();
        }

        private void NormalizeSel(out Point a, out Point b)
        {
            a = b = new Point(-1, -1);
            if (_selStart == null || _selEnd == null) return;
            a = _selStart.Value; b = _selEnd.Value;
            if (b.Y < a.Y || b.Y == a.Y && b.X < a.X) { var t = a; a = b; b = t; }
        }

        private static bool InSel(int line, int x, Point a, Point b)
        {
            if (a.Y < 0) return false;
            if (line < a.Y || line > b.Y) return false;
            if (a.Y == b.Y) return x >= a.X && x < b.X;
            if (line == a.Y) return x >= a.X;
            if (line == b.Y) return x < b.X;
            return true;
        }

        public string SelectedText()
        {
            NormalizeSel(out var a, out var b);
            if (a.Y < 0) return "";
            var sb = new StringBuilder();
            for (int y = a.Y; y <= b.Y; y++)
            {
                var line = LineAt(y);
                if (line == null) continue;
                int from = y == a.Y ? a.X : 0, to = y == b.Y ? b.X : line.Length;
                var s = new StringBuilder();
                for (int x = from; x < Math.Min(to, line.Length); x++) s.Append(line[x].Ch);
                sb.Append(s.ToString().TrimEnd());
                if (y != b.Y) sb.Append("\r\n");
            }
            return sb.ToString();
        }

        public void CopySelection()
        {
            var t = SelectedText();
            if (t.Length > 0) try { Clipboard.SetText(t); } catch { }
        }

        public void PasteClipboard()
        {
            try { if (Clipboard.ContainsText()) Paste(Clipboard.GetText()); } catch { }
        }

        /// <summary>Todo el contenido (historial + pantalla) como texto.</summary>
        public string AllText()
        {
            var sb = new StringBuilder();
            int total = _scrollback.Count + Rows;
            int last = total - 1;
            while (last >= 0 && IsBlank(LineAt(last))) last--;
            for (int i = 0; i <= last; i++)
            {
                var l = LineAt(i);
                var s = new StringBuilder(l.Length);
                foreach (var c in l) s.Append(c.Ch);
                sb.Append(s.ToString().TrimEnd()).Append("\r\n");
            }
            return sb.ToString();
        }

        public void ClearAll()
        {
            _scrollback.Clear();
            for (int y = 0; y < Rows; y++) _screen[y] = NewLine(Cols);
            _cx = _cy = 0;
            _viewOffset = 0;
            _selStart = _selEnd = null;
            UpdateScroll();
            Invalidate();
        }

        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }
    }
}
