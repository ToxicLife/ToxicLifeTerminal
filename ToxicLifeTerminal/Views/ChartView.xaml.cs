using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using ToxicLifeTerminal.Models.ScottPlotLogic.Interfaces;
using ToxicLifeTerminal.Models.ScottPlotLogic.Rendering;
using ToxicLifeTerminal.ViewModels;

namespace ToxicLifeTerminal.Views
{
    public partial class ChartView : UserControl
    {
        private readonly IMarketChartRenderer _renderer;
        private ChartViewModel? _currentViewModel;
        private bool _hasInitialRender;

        public ChartView()
        {
            InitializeComponent();

            _renderer = new MarketChartRenderer();
            _renderer.Initialize(MarketPlot.Plot);

            DataContextChanged += OnDataContextChanged;
            Unloaded += OnUnloaded;
        }

        private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
        {
            if (_currentViewModel is not null)
            {
                _currentViewModel.ChartUpdated -= OnChartUpdated;
            }

            _currentViewModel = e.NewValue as ChartViewModel;

            if (_currentViewModel is not null)
            {
                _currentViewModel.ChartUpdated += OnChartUpdated;
                RenderLatestData();
            }
        }

        private void OnChartUpdated()
        {
            Dispatcher.BeginInvoke(DispatcherPriority.Render, RenderLatestData);
        }

        private void RenderLatestData()
        {
            if (_currentViewModel is null)
                return;

            var (candles, boxes) = _currentViewModel.GetChartSnapshot();
            if (candles.Length == 0)
                return;

            bool shouldAutoScale = !_hasInitialRender || _currentViewModel.IsAutoScaleEnabled;
            _hasInitialRender = true;

            _renderer.Render(MarketPlot.Plot, candles, boxes, shouldAutoScale);
            MarketPlot.Refresh();
        }

        private void OnUnloaded(object sender, RoutedEventArgs e)
        {
            if (_currentViewModel is not null)
            {
                _currentViewModel.ChartUpdated -= OnChartUpdated;
                _currentViewModel = null;
            }
        }

        private void OnPlotUserInteraction(object sender, System.Windows.Input.InputEventArgs e)
        {
            if (_currentViewModel is { IsAutoScaleEnabled: true })
            {
                _currentViewModel.IsAutoScaleEnabled = false;
            }
        }
    }
}
