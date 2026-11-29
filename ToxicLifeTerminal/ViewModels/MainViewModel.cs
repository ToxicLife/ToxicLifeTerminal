using CommunityToolkit.Mvvm.ComponentModel;
using System.Security.Cryptography;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.ViewModels
{
    public sealed partial class MainViewModel : ObservableObject, IDisposable, IAsyncDisposable
    {
        private readonly IAuthService _authService;
        private readonly ISessionStateNotifier _sessionNotifier;
        private readonly INavigationService _navigationService;
        private readonly IUiDispatcher _uiDispatcher;
        private readonly CancellationTokenSource _disposeCts = new();
        private readonly SemaphoreSlim _initLock = new(1, 1);
        private int _isDisposed;

        [ObservableProperty]
        public partial ObservableObject? CurrentPageViewModel { get; set; }

        [ObservableProperty]
        public partial bool IsInitializing { get; set; } = true;

        public MainViewModel(
            IAuthService authService,
            ISessionStateNotifier sessionNotifier,
            INavigationService navigationService,
            IUiDispatcher uiDispatcher)
        {
            _authService = authService ?? throw new ArgumentNullException(nameof(authService));
            _sessionNotifier = sessionNotifier ?? throw new ArgumentNullException(nameof(sessionNotifier));
            _navigationService = navigationService ?? throw new ArgumentNullException(nameof(navigationService));
            _uiDispatcher = uiDispatcher ?? throw new ArgumentNullException(nameof(uiDispatcher));

            _navigationService.CurrentViewModelChangedAsync += OnCurrentViewModelChangedAsync;
            _sessionNotifier.SessionExpired += OnSessionExpired;
        }

        private bool IsDisposed => Volatile.Read(ref _isDisposed) == 1;

        private Task OnCurrentViewModelChangedAsync(ObservableObject? nextViewModel)
        {
            if (IsDisposed) return Task.CompletedTask;

            return _uiDispatcher.InvokeAsync(() =>
            {
                if (!IsDisposed)
                {
                    CurrentPageViewModel = nextViewModel;
                }
            }, _disposeCts.Token);
        }

        private void OnSessionExpired(object? sender, EventArgs e)
        {
            if (IsDisposed) return;
            _ = HandleSessionExpiredAsync();
        }

        private async Task HandleSessionExpiredAsync()
        {
            try
            {
                if (IsDisposed) return;
                await _navigationService.NavigateToLoginAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (IsDisposed)
            {
            }
            catch
            {
                if (!IsDisposed)
                {
                    Environment.FailFast("Critical failure during session expiration handling.");
                }
            }
        }

        public async Task InitializeAsync()
        {
            if (IsDisposed) return;

            if (!await _initLock.WaitAsync(0).ConfigureAwait(false))
            {
                return;
            }

            try
            {
                if (IsDisposed) return;

                await SetInitializingStateAsync(true).ConfigureAwait(false);
                await _navigationService.ClearAsync(CancellationToken.None).ConfigureAwait(false);

                if (await _authService.TryRestoreAndRotateSessionAsync().ConfigureAwait(false))
                {
                    await _navigationService.NavigateToChartAsync(CancellationToken.None).ConfigureAwait(false);
                }
                else
                {
                    await _navigationService.NavigateToLoginAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }
            catch (CryptographicException)
            {
                Environment.FailFast("Cryptographic integrity violation during startup.");
            }
            catch (OperationCanceledException) when (IsDisposed)
            {
            }
            catch
            {
                if (!IsDisposed)
                {
                    await _navigationService.NavigateToLoginAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }
            finally
            {
                if (!IsDisposed)
                {
                    await SetInitializingStateAsync(false).ConfigureAwait(false);
                }
                _initLock.Release();
            }
        }

        private Task SetInitializingStateAsync(bool value)
        {
            return _uiDispatcher.InvokeAsync(() =>
            {
                if (!IsDisposed)
                {
                    IsInitializing = value;
                }
            }, _disposeCts.Token);
        }

        private void UnsubscribeAndClear()
        {
            _sessionNotifier.SessionExpired -= OnSessionExpired;
            _navigationService.CurrentViewModelChangedAsync -= OnCurrentViewModelChangedAsync;
            _uiDispatcher.Invoke(() => CurrentPageViewModel = null);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _isDisposed, 1) == 1) return;

            _disposeCts.Cancel();
            UnsubscribeAndClear();
            _disposeCts.Dispose();
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _isDisposed, 1) == 1) return;

            await _disposeCts.CancelAsync().ConfigureAwait(false);
            UnsubscribeAndClear();
            _disposeCts.Dispose();
        }
    }
}
