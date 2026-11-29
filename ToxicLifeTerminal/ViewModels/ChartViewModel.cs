using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ScottPlot;
using System.Globalization;
using System.Security;
using System.Security.Cryptography;
using ToxicLifeTerminal.Models.ScottPlotLogic;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Network.Interfaces;

namespace ToxicLifeTerminal.ViewModels
{
    public sealed partial class ChartViewModel : ObservableObject, ISensitiveViewModel, IAsyncDisposable, IDisposable
    {
        private const int MaxHistoryCandles = 2880;
        private static readonly TimeSpan CandleTimeFrame = TimeSpan.FromMinutes(1);
        private static readonly Uri StreamEndpointUri = new("wss://toxicterminaltunnel.duckdns.org:57793/ws/market", UriKind.Absolute);

        private readonly IMarketStreamService _streamService;
        private readonly IAuthService _authService;
        private readonly INavigationService _navigationService;
        private readonly IUiDispatcher _uiDispatcher;
        private readonly CancellationTokenSource _disposeCts = new();
        private readonly object _chartSyncLock = new();
        private readonly List<OHLC> _candles = new(MaxHistoryCandles);
        private readonly List<OiBoxData> _boxes = new(MaxHistoryCandles);
        private int _disposed;

        [ObservableProperty] private string _connectionStatus = "Ожидание подключения...";
        [ObservableProperty] private bool _isAutoScaleEnabled = true;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(IsNotBusy))]

        private bool _isBusy;

        public bool IsNotBusy => !IsBusy;

        public event Action? ChartUpdated;

        public ChartViewModel(
            IMarketStreamService streamService,
            IAuthService authService,
            INavigationService navigationService,
            IUiDispatcher uiDispatcher)
        {
            _streamService = streamService ?? throw new ArgumentNullException(nameof(streamService));
            _authService = authService ?? throw new ArgumentNullException(nameof(authService));
            _navigationService = navigationService ?? throw new ArgumentNullException(nameof(navigationService));
            _uiDispatcher = uiDispatcher ?? throw new ArgumentNullException(nameof(uiDispatcher));

            _streamService.ConnectionStateChanged += OnConnectionStateChanged;
            _streamService.MessageReceived += OnMessageReceived;

            _ = ConnectStreamAsync();
        }

        partial void OnIsAutoScaleEnabledChanged(bool value)
        {
            if (value)
            {
                ChartUpdated?.Invoke();
            }
        }

        private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public (OHLC[] Candles, OiBoxData[] Boxes) GetChartSnapshot()
        {
            lock (_chartSyncLock)
            {
                return (_candles.ToArray(), _boxes.ToArray());
            }
        }

        private void OnMessageReceived(object? sender, string message)
        {
            if (IsDisposed) return;

            if (message.StartsWith("H|", StringComparison.Ordinal))
            {
                if (TryParseHistoryPayload(message, out List<OHLC> historyCandles, out List<OiBoxData> historyBoxes))
                {
                    ApplyHistorySnapshot(historyCandles, historyBoxes);
                    ChartUpdated?.Invoke();
                }
                return;
            }

            if (TryParseMarketPayload(message, out OHLC incomingCandle, out List<OiBoxData> incomingBoxes))
            {
                ApplyMarketUpdate(incomingCandle, incomingBoxes);
                ChartUpdated?.Invoke();
            }
        }

        private void ApplyHistorySnapshot(List<OHLC> historyCandles, List<OiBoxData> historyBoxes)
        {
            lock (_chartSyncLock)
            {
                _candles.Clear();
                _candles.AddRange(historyCandles);

                if (_candles.Count > MaxHistoryCandles)
                {
                    _candles.RemoveRange(0, _candles.Count - MaxHistoryCandles);
                }

                _boxes.Clear();
                _boxes.AddRange(historyBoxes);

                if (_boxes.Count > MaxHistoryCandles * 2)
                {
                    _boxes.RemoveRange(0, _boxes.Count - MaxHistoryCandles * 2);
                }
            }
        }

        private void ApplyMarketUpdate(OHLC incomingCandle, List<OiBoxData> incomingBoxes)
        {
            lock (_chartSyncLock)
            {
                if (_candles.Count > 0 && _candles[^1].DateTime == incomingCandle.DateTime)
                {
                    _candles[^1] = incomingCandle;
                }
                else
                {
                    _candles.Add(incomingCandle);
                    if (_candles.Count > MaxHistoryCandles)
                    {
                        _candles.RemoveAt(0);
                    }
                }

                if (incomingBoxes.Count > 0)
                {
                    double thresholdXMin = incomingBoxes[0].XMin;

                    while (_boxes.Count > 0 && _boxes[^1].XMin >= thresholdXMin)
                    {
                        _boxes.RemoveAt(_boxes.Count - 1);
                    }

                    _boxes.AddRange(incomingBoxes);

                    if (_boxes.Count > MaxHistoryCandles * 2)
                    {
                        _boxes.RemoveRange(0, _boxes.Count - MaxHistoryCandles * 2);
                    }
                }
            }
        }

        private static bool TryParseHistoryPayload(
            string payload,
            out List<OHLC> candles,
            out List<OiBoxData> boxes)
        {
            candles = [];
            boxes = [];

            ReadOnlySpan<char> body = payload.AsSpan(2);
            int pipeIndex = body.IndexOf('|');
            if (pipeIndex < 0)
                return false;

            ReadOnlySpan<char> candlesSpan = body[..pipeIndex];
            ReadOnlySpan<char> boxesSpan = body[(pipeIndex + 1)..];

            while (!candlesSpan.IsEmpty)
            {
                int semiIndex = candlesSpan.IndexOf(';');
                ReadOnlySpan<char> itemSpan;

                if (semiIndex >= 0)
                {
                    itemSpan = candlesSpan[..semiIndex];
                    candlesSpan = candlesSpan[(semiIndex + 1)..];
                }
                else
                {
                    itemSpan = candlesSpan;
                    candlesSpan = ReadOnlySpan<char>.Empty;
                }

                if (TryParseCandle(itemSpan, out OHLC candle))
                {
                    candles.Add(candle);
                }
            }

            while (!boxesSpan.IsEmpty)
            {
                int semiIndex = boxesSpan.IndexOf(';');
                ReadOnlySpan<char> itemSpan;

                if (semiIndex >= 0)
                {
                    itemSpan = boxesSpan[..semiIndex];
                    boxesSpan = boxesSpan[(semiIndex + 1)..];
                }
                else
                {
                    itemSpan = boxesSpan;
                    boxesSpan = ReadOnlySpan<char>.Empty;
                }

                if (TryParseBox(itemSpan, out OiBoxData box))
                {
                    boxes.Add(box);
                }
            }

            return candles.Count > 0 || boxes.Count > 0;
        }

        private static bool TryParseMarketPayload(
            string payload,
            out OHLC candle,
            out List<OiBoxData> boxes)
        {
            candle = default;
            boxes = [];

            if (string.IsNullOrWhiteSpace(payload))
                return false;

            int pipeIndex = payload.IndexOf('|');
            if (pipeIndex <= 0 || pipeIndex == payload.Length - 1)
                return false;

            ReadOnlySpan<char> candleSpan = payload.AsSpan(0, pipeIndex);
            ReadOnlySpan<char> boxesSpan = payload.AsSpan(pipeIndex + 1);

            if (!TryParseCandle(candleSpan, out candle))
                return false;

            while (!boxesSpan.IsEmpty)
            {
                int semiIndex = boxesSpan.IndexOf(';');
                ReadOnlySpan<char> singleBoxSpan;

                if (semiIndex >= 0)
                {
                    singleBoxSpan = boxesSpan[..semiIndex];
                    boxesSpan = boxesSpan[(semiIndex + 1)..];
                }
                else
                {
                    singleBoxSpan = boxesSpan;
                    boxesSpan = ReadOnlySpan<char>.Empty;
                }

                if (TryParseBox(singleBoxSpan, out var box))
                {
                    boxes.Add(box);
                }
            }

            return boxes.Count > 0;
        }

        private static bool TryParseCandle(ReadOnlySpan<char> span, out OHLC candle)
        {
            candle = default;
            Span<System.Range> ranges = stackalloc System.Range[5];
            if (span.Split(ranges, ',') != 5)
                return false;

            if (!double.TryParse(span[ranges[0]], NumberStyles.Float, CultureInfo.InvariantCulture, out double open) ||
                !double.TryParse(span[ranges[1]], NumberStyles.Float, CultureInfo.InvariantCulture, out double high) ||
                !double.TryParse(span[ranges[2]], NumberStyles.Float, CultureInfo.InvariantCulture, out double low) ||
                !double.TryParse(span[ranges[3]], NumberStyles.Float, CultureInfo.InvariantCulture, out double close) ||
                !DateTimeOffset.TryParse(span[ranges[4]], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset openTimeOffset))
            {
                return false;
            }

            candle = new OHLC(open, high, low, close, openTimeOffset.UtcDateTime, CandleTimeFrame);
            return true;
        }

        private static bool TryParseBox(ReadOnlySpan<char> span, out OiBoxData box)
        {
            box = default;
            Span<System.Range> ranges = stackalloc System.Range[5];
            if (span.Split(ranges, ',') != 5)
                return false;

            if (!double.TryParse(span[ranges[0]], NumberStyles.Float, CultureInfo.InvariantCulture, out double xMin) ||
                !double.TryParse(span[ranges[1]], NumberStyles.Float, CultureInfo.InvariantCulture, out double xMax) ||
                !double.TryParse(span[ranges[2]], NumberStyles.Float, CultureInfo.InvariantCulture, out double yMin) ||
                !double.TryParse(span[ranges[3]], NumberStyles.Float, CultureInfo.InvariantCulture, out double yMax) ||
                !double.TryParse(span[ranges[4]], NumberStyles.Float, CultureInfo.InvariantCulture, out double delta))
            {
                return false;
            }

            box = new OiBoxData(xMin, xMax, yMin, yMax, delta);
            return true;
        }

        private async Task ConnectStreamAsync()
        {
            if (IsDisposed) return;

            try
            {
                await _streamService.ConnectAsync(StreamEndpointUri, _disposeCts.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is CryptographicException or SecurityException)
            {
                Environment.FailFast("Security violation during market stream connection.");
            }
            catch (OperationCanceledException) when (IsDisposed)
            {
            }
            catch (UnauthorizedAccessException)
            {
                if (!IsDisposed)
                {
                    await UpdateUiSafeAsync(() => ConnectionStatus = "Подписка не активна или истекла.");
                }
            }
            catch
            {
                if (!IsDisposed)
                {
                    await UpdateUiSafeAsync(() => ConnectionStatus = "Ошибка подключения к потоку данных.");
                }
            }
        }

        private void OnConnectionStateChanged(object? sender, string status)
        {
            if (IsDisposed) return;
            string safeStatus = SanitizeForUi(status, maxLen: 128);
            _ = UpdateUiSafeAsync(() => ConnectionStatus = safeStatus);
        }

        private async Task UpdateUiSafeAsync(Action updateAction)
        {
            if (IsDisposed) return;

            try
            {
                await _uiDispatcher.InvokeAsync(() =>
                {
                    if (!IsDisposed)
                    {
                        updateAction();
                    }
                }, _disposeCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        private static string SanitizeForUi(string? input, int maxLen)
        {
            if (string.IsNullOrEmpty(input))
                return string.Empty;

            int length = Math.Min(input.Length, maxLen);
            return string.Create(length, (input, length), static (span, state) =>
            {
                for (int i = 0; i < state.length; i++)
                {
                    char c = state.input[i];
                    span[i] = char.IsControl(c) ? ' ' : c;
                }
            });
        }

        [RelayCommand]
        private async Task LogoutAsync()
        {
            if (IsBusy || IsDisposed)
                return;

            IsBusy = true;
            try
            {
                await _streamService.DisconnectAsync().ConfigureAwait(false);
                await _authService.LogoutAsync(CancellationToken.None).ConfigureAwait(false);
                await _navigationService.NavigateToLoginAsync(CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                if (!IsDisposed)
                {
                    IsBusy = false;
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            _streamService.ConnectionStateChanged -= OnConnectionStateChanged;
            _streamService.MessageReceived -= OnMessageReceived;

            await _disposeCts.CancelAsync().ConfigureAwait(false);

            try
            {
                await _streamService.DisconnectAsync().ConfigureAwait(false);
            }
            catch
            {
            }

            _disposeCts.Dispose();
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            _streamService.ConnectionStateChanged -= OnConnectionStateChanged;
            _streamService.MessageReceived -= OnMessageReceived;

            _disposeCts.Cancel();

            try
            {
                Task.Run(() => _streamService.DisconnectAsync()).GetAwaiter().GetResult();
            }
            catch
            {
            }

            _disposeCts.Dispose();
        }
    }
}
