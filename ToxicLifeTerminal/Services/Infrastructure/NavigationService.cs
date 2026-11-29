using CommunityToolkit.Mvvm.ComponentModel;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using ToxicLifeTerminal.Models.Auth;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Security.Interfaces;
using ToxicLifeTerminal.ViewModels;

namespace ToxicLifeTerminal.Services.Infrastructure
{
    public sealed class NavigationService : INavigationService, IDisposable
    {
        private readonly IServiceScopeFactory _scopeFactory;
        private readonly ITokenStorageService _tokenStorage;
        private readonly SemaphoreSlim _navigationLock = new(1, 1);
        private readonly Lock _scopeSync = new();
        private readonly CancellationTokenSource _disposeCts = new();

        private AsyncServiceScope? _currentScope;
        private ObservableObject? _currentViewModel;
        private int _isDisposed;

        public ObservableObject? CurrentViewModel => Volatile.Read(ref _currentViewModel);
        public event Func<ObservableObject?, Task>? CurrentViewModelChangedAsync;

        public NavigationService(
            IServiceScopeFactory scopeFactory,
            ITokenStorageService tokenStorage)
        {
            _scopeFactory = scopeFactory ?? throw new ArgumentNullException(nameof(scopeFactory));
            _tokenStorage = tokenStorage ?? throw new ArgumentNullException(nameof(tokenStorage));
        }

        private bool IsDisposed => Volatile.Read(ref _isDisposed) == 1;

        public Task NavigateToLoginAsync(CancellationToken ct = default) =>
            NavigateCoreAsync<LoginViewModel>(ct: ct);

        public Task NavigateToRegisterAsync(CancellationToken ct = default) =>
            NavigateCoreAsync<RegisterViewModel>(ct: ct);

        public async Task NavigateToTwoFaLoginAsync(byte[] challengeTokenBytes, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(challengeTokenBytes);

            try
            {
                ObjectDisposedException.ThrowIf(IsDisposed, this);

                await NavigateCoreAsync<TwoFaLoginViewModel>(
                    vm => vm.Initialize(challengeTokenBytes),
                    allowSameType: true,
                    ct: ct).ConfigureAwait(false);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(challengeTokenBytes);
            }
        }

        public async Task NavigateToTwoFaRegisterAsync(RegisterStep1Result setupResult, CancellationToken ct = default)
        {
            ArgumentNullException.ThrowIfNull(setupResult);

            try
            {
                ObjectDisposedException.ThrowIf(IsDisposed, this);

                await NavigateCoreAsync<TwoFaRegisterViewModel>(
                    vm => vm.Initialize(setupResult),
                    allowSameType: true,
                    ct: ct).ConfigureAwait(false);
            }
            finally
            {
                setupResult.Dispose();
            }
        }

        public Task NavigateToChartAsync(CancellationToken ct = default) =>
            ExecuteLockedAsync(async linkedCt =>
            {
                if (!_tokenStorage.HasToken())
                {
                    await NavigateWithoutLockAsync<LoginViewModel>(ct: linkedCt).ConfigureAwait(false);
                    return;
                }

                await NavigateWithoutLockAsync<ChartViewModel>(ct: linkedCt).ConfigureAwait(false);
            }, ct);

        public Task ClearAsync(CancellationToken ct = default) =>
            ExecuteLockedAsync(linkedCt => SwitchScopeInternalAsync(null, null, linkedCt), ct);

        private Task NavigateCoreAsync<TViewModel>(
            Action<TViewModel>? initialize = null,
            bool allowSameType = false,
            CancellationToken ct = default)
            where TViewModel : ObservableObject =>
            ExecuteLockedAsync(linkedCt => NavigateWithoutLockAsync(initialize, allowSameType, linkedCt), ct);

        private async Task ExecuteLockedAsync(Func<CancellationToken, Task> action, CancellationToken ct)
        {
            if (IsDisposed) return;

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
            await _navigationLock.WaitAsync(linkedCts.Token).ConfigureAwait(false);

            try
            {
                if (IsDisposed) return;
                await action(linkedCts.Token).ConfigureAwait(false);
            }
            finally
            {
                _navigationLock.Release();
            }
        }

        private async Task NavigateWithoutLockAsync<TViewModel>(
            Action<TViewModel>? initialize = null,
            bool allowSameType = false,
            CancellationToken ct = default)
            where TViewModel : ObservableObject
        {
            ct.ThrowIfCancellationRequested();

            if (!allowSameType && _currentViewModel is TViewModel)
                return;

            var nextScope = _scopeFactory.CreateAsyncScope();
            try
            {
                var nextViewModel = nextScope.ServiceProvider.GetRequiredService<TViewModel>();
                initialize?.Invoke(nextViewModel);

                if (IsDisposed || ct.IsCancellationRequested)
                {
                    await DisposeScopeSafelyAsync(nextScope).ConfigureAwait(false);
                    ct.ThrowIfCancellationRequested();
                    return;
                }

                await SwitchScopeInternalAsync(nextViewModel, nextScope, ct).ConfigureAwait(false);
            }
            catch
            {
                await DisposeScopeSafelyAsync(nextScope).ConfigureAwait(false);
                throw;
            }
        }

        private async Task SwitchScopeInternalAsync(
            ObservableObject? nextViewModel,
            AsyncServiceScope? nextScope,
            CancellationToken ct)
        {
            AsyncServiceScope? previousScope;
            ObservableObject? previousViewModel;

            lock (_scopeSync)
            {
                if (IsDisposed)
                {
                    if (nextScope is { } unattachedScope)
                    {
                        _ = DisposeScopeSafelyAsync(unattachedScope);
                    }
                    return;
                }

                previousScope = _currentScope;
                previousViewModel = _currentViewModel;

                _currentScope = nextScope;
                Volatile.Write(ref _currentViewModel, nextViewModel);
            }

            try
            {
                var handler = CurrentViewModelChangedAsync;
                if (handler is not null && !IsDisposed)
                {
                    foreach (var singleHandler in Delegate.EnumerateInvocationList(handler))
                    {
                        ct.ThrowIfCancellationRequested();
                        await singleHandler(nextViewModel).ConfigureAwait(false);
                    }
                }
            }
            finally
            {
                if (previousScope is { } scopeToDispose)
                {
                    bool needsGc = previousViewModel is ISensitiveViewModel;

                    await DisposeScopeSafelyAsync(scopeToDispose).ConfigureAwait(false);

                    if (needsGc)
                    {
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                        GC.WaitForPendingFinalizers();
                        GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, blocking: true, compacting: true);
                    }
                }
            }
        }

        private static async ValueTask DisposeScopeSafelyAsync(AsyncServiceScope scope)
        {
            try
            {
                await scope.DisposeAsync().ConfigureAwait(false);
            }
            catch
            { }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _isDisposed, 1) == 1) return;

            _disposeCts.Cancel();
            CurrentViewModelChangedAsync = null;

            AsyncServiceScope? scopeToDispose;
            lock (_scopeSync)
            {
                scopeToDispose = _currentScope;
                _currentScope = null;
                Volatile.Write(ref _currentViewModel, null);
            }

            if (scopeToDispose is { } scope)
            {
                try
                {
                    Task.Run(async () => await scope.DisposeAsync().ConfigureAwait(false))
                        .GetAwaiter()
                        .GetResult();
                }
                catch
                { }
            }

            _disposeCts.Dispose();
        }
    }
}
