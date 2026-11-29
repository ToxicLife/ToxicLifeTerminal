using ScottPlot;

namespace ToxicLifeTerminal.Models.ScottPlotLogic.Interfaces
{
    public interface IMarketChartRenderer
    {
        void Initialize(Plot plot);
        void Render(Plot plot, IReadOnlyList<OHLC> candles, IReadOnlyList<OiBoxData> boxes, bool autoScale);
    }
}
