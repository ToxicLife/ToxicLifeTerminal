using ScottPlot;
using ScottPlot.TickGenerators;
using ToxicLifeTerminal.Models.ScottPlotLogic.Interfaces;

namespace ToxicLifeTerminal.Models.ScottPlotLogic.Rendering
{
    public sealed class MarketChartRenderer : IMarketChartRenderer
    {
        private const int VisibleCandlesCount = 60;
        private const int BlankCandlesPadding = 5;

        private static readonly Color GrayColor = Color.FromHex("#898282");
        private static readonly Color BlackColor = Color.FromHex("#000000");
        private static readonly Color WhiteColor = Color.FromHex("#FFFFFF");
        private static readonly Color PositiveLineColor = Color.FromHex("#00FF00");
        private static readonly Color PositiveFillColor = PositiveLineColor.WithAlpha(0.15);
        private static readonly Color NegativeLineColor = Color.FromHex("#FF0000");
        private static readonly Color NegativeFillColor = NegativeLineColor.WithAlpha(0.15);

        public void Initialize(Plot plot)
        {
            plot.FigureBackground.Color = BlackColor;
            plot.DataBackground.Color = BlackColor;

            plot.Axes.Left.IsVisible = false;
            plot.Axes.Right.IsVisible = true;
            plot.Axes.Right.TickGenerator = new NumericAutomatic
            {
                LabelFormatter = static value => value.ToString("F2")
            };
            plot.Axes.Right.FrameLineStyle.Color = GrayColor;
            plot.Axes.Right.TickLabelStyle.ForeColor = GrayColor;
            plot.Axes.Right.MajorTickStyle.Color = BlackColor;

            plot.Axes.DateTimeTicksBottom();
            plot.Axes.Bottom.TickGenerator = new DateTimeAutomatic
            {
                LabelFormatter = static dateTime => dateTime.ToString("HH:mm")
            };
            plot.Axes.Bottom.FrameLineStyle.Color = GrayColor;
            plot.Axes.Bottom.TickLabelStyle.ForeColor = GrayColor;
            plot.Axes.Bottom.MajorTickStyle.Color = BlackColor;

            plot.Grid.MajorLineColor = GrayColor;
            plot.Grid.YAxis = plot.Axes.Right;
            plot.Grid.MajorLinePattern = LinePattern.Dotted;
        }

        public void Render(Plot plot, IReadOnlyList<OHLC> candles, IReadOnlyList<OiBoxData> boxes, bool autoScale)
        {
            plot.Clear();

            if (candles.Count > 0)
            {
                var candlePlot = plot.Add.Candlestick(candles.ToList());
                candlePlot.Axes.YAxis = plot.Axes.Right;
            }

            for (int i = 0; i < boxes.Count; i++)
            {
                DrawOiBox(plot, boxes[i]);
            }

            if (autoScale)
            {
                AutoScaleWindow(plot, VisibleCandlesCount, candles);
            }
        }

        private static void DrawOiBox(Plot plot, in OiBoxData box)
        {
            bool isPositive = box.Delta >= 0;
            var fillColor = isPositive ? PositiveFillColor : NegativeFillColor;
            var lineColor = isPositive ? PositiveLineColor : NegativeLineColor;

            var rect = new CoordinateRect(box.XMin, box.XMax, box.YMin, box.YMax);
            var rectPlot = plot.Add.Rectangle(rect);

            rectPlot.FillStyle.Color = fillColor;
            rectPlot.LineStyle.Color = lineColor;
            rectPlot.LineStyle.Width = 1;
            rectPlot.Axes.YAxis = plot.Axes.Right;

            string text = isPositive ? $"+{box.Delta:F0}" : $"{box.Delta:F0}";
            double xMid = box.XMin + (box.XMax - box.XMin) / 2.0;
            double yMid = box.YMin + (box.YMax - box.YMin) / 2.0;

            var textPlot = plot.Add.Text(text, xMid, yMid);
            textPlot.LabelFontColor = WhiteColor;
            textPlot.LabelFontSize = 9;
            textPlot.LabelBold = true;
            textPlot.Axes.YAxis = plot.Axes.Right;
            textPlot.LabelAlignment = Alignment.LowerCenter;
        }

        private static void AutoScaleWindow(Plot plot, int countToShow, IReadOnlyList<OHLC> candles)
        {
            if (candles.Count == 0)
                return;

            int totalCandles = candles.Count;
            int startIndex = Math.Max(0, totalCandles - countToShow);
            int endIndex = totalCandles - 1;

            double xMinReal = candles[startIndex].DateTime.ToOADate();
            double xMaxReal = candles[endIndex].DateTime.ToOADate();

            double candleWidth = endIndex > startIndex
                ? (xMaxReal - xMinReal) / (endIndex - startIndex)
                : 1.0 / 1440.0;

            double xMin = xMinReal - (candleWidth * 0.5);
            double xMax = xMaxReal + (candleWidth * 0.5) + (candleWidth * BlankCandlesPadding);

            plot.Axes.SetLimitsX(xMin, xMax);

            double yMin = double.MaxValue;
            double yMax = double.MinValue;

            for (int i = startIndex; i <= endIndex; i++)
            {
                var candle = candles[i];
                if (candle.Low < yMin) yMin = candle.Low;
                if (candle.High > yMax) yMax = candle.High;
            }

            double pad = (yMax - yMin) * 0.05;
            if (pad == 0) pad = 1.0;

            plot.Axes.SetLimitsY(yMin - pad, yMax + pad, plot.Axes.Right);
        }
    }
}
