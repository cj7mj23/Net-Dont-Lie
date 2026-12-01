using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace NetDontLie.Ui
{
    /// <summary>
    /// Gráfica de líneas en tiempo real con escala automática. Cada punto puede ser NaN (= pérdida),
    /// que se marca en rojo en la base. Pensada para velocidades y latencias.
    /// </summary>
    public sealed class Graph : Control
    {
        private readonly int _capacity;
        private readonly List<Series> _series = new List<Series>();
        public Func<double, string> Format = v => v.ToString("0");
        public bool Dark { get; set; }
        public string Title { get; set; }
        public double MinScale { get; set; } = 1;

        private sealed class Series
        {
            public string Name;
            public Color Color;
            public bool Fill;
            public readonly Queue<double> Points = new Queue<double>();
        }

        public Graph(int capacity = 120)
        {
            _capacity = capacity;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw | ControlStyles.UserPaint, true);
        }

        public void AddSeries(string name, Color color, bool fill = false) =>
            _series.Add(new Series { Name = name, Color = color, Fill = fill });

        public void Push(params double[] values)
        {
            for (int i = 0; i < _series.Count && i < values.Length; i++)
            {
                var q = _series[i].Points;
                q.Enqueue(values[i]);
                while (q.Count > _capacity) q.Dequeue();
            }
            Invalidate();
        }

        public void Clear()
        {
            foreach (var s in _series) s.Points.Clear();
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            var back = Dark ? Theme.TileBack : Theme.Back;
            var grid = Dark ? Theme.GridDark : Theme.Blend(Theme.Back, Theme.Fore, 0.12);
            var text = Dark ? Theme.TextDim : Theme.Muted;
            g.Clear(back);
            g.SmoothingMode = SmoothingMode.AntiAlias;

            double max = MinScale;
            foreach (var s in _series)
                foreach (var p in s.Points)
                    if (!double.IsNaN(p) && p > max) max = p;
            max = Nice(max * 1.1);

            var plot = new Rectangle(4, 4, Width - 8, Height - 8);
            using (var gp = new Pen(grid))
            using (var tb = new SolidBrush(text))
            {
                for (int i = 0; i <= 3; i++)
                {
                    int y = plot.Top + plot.Height * i / 4;
                    g.DrawLine(gp, plot.Left, y, plot.Right, y);
                }
                g.DrawString(Format(max), Theme.Small, tb, plot.Left + 2, plot.Top);
                if (!string.IsNullOrEmpty(Title))
                {
                    var sz = g.MeasureString(Title, Theme.Small);
                    g.DrawString(Title, Theme.Small, tb, plot.Right - sz.Width - 2, plot.Top);
                }
            }

            float step = plot.Width / (float)Math.Max(1, _capacity - 1);
            foreach (var s in _series)
            {
                var pts = s.Points.ToArray();
                if (pts.Length == 0) continue;
                float x0 = plot.Right - (pts.Length - 1) * step;
                var run = new List<PointF>();
                using (var pen = new Pen(s.Color, 1.6f))
                using (var fill = new SolidBrush(Color.FromArgb(50, s.Color)))
                using (var lossPen = new Pen(Theme.Bad, Math.Max(2f, step)))
                {
                    void Flush()
                    {
                        if (run.Count >= 2)
                        {
                            if (s.Fill)
                            {
                                var poly = new List<PointF>(run) { new PointF(run[run.Count - 1].X, plot.Bottom), new PointF(run[0].X, plot.Bottom) };
                                g.FillPolygon(fill, poly.ToArray());
                            }
                            g.DrawLines(pen, run.ToArray());
                        }
                        else if (run.Count == 1) g.FillEllipse(pen.Brush, run[0].X - 1.5f, run[0].Y - 1.5f, 3, 3);
                        run.Clear();
                    }
                    for (int i = 0; i < pts.Length; i++)
                    {
                        float x = x0 + i * step;
                        if (double.IsNaN(pts[i]))
                        {
                            Flush();
                            g.DrawLine(lossPen, x, plot.Bottom - 6, x, plot.Bottom);
                            continue;
                        }
                        float y = plot.Bottom - (float)(pts[i] / max * plot.Height);
                        run.Add(new PointF(x, y));
                    }
                    Flush();
                }
            }
        }

        private static double Nice(double v)
        {
            if (v <= 0) return 1;
            var exp = Math.Pow(10, Math.Floor(Math.Log10(v)));
            var f = v / exp;
            double n = f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10;
            return n * exp;
        }
    }
}
