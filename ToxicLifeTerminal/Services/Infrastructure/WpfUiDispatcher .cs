using System.Windows;
using System.Windows.Threading;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;

namespace ToxicLifeTerminal.Services.Infrastructure
{
    public sealed class WpfUiDispatcher : IUiDispatcher
    {
        private readonly Dispatcher _dispatcher;

        public WpfUiDispatcher()
        {
            _dispatcher = Application.Current?.Dispatcher
                ?? throw new InvalidOperationException("WPF Application Dispatcher is unavailable.");
        }

        public bool CheckAccess() => _dispatcher.CheckAccess();

        public async Task InvokeAsync(Action action, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(action);
            cancellationToken.ThrowIfCancellationRequested();

            if (_dispatcher.HasShutdownStarted || _dispatcher.HasShutdownFinished)
            {
                return;
            }

            if (_dispatcher.CheckAccess())
            {
                action();
                return;
            }

            try
            {
                await _dispatcher.InvokeAsync(action, DispatcherPriority.Normal, cancellationToken)
                    .Task.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (TaskCanceledException) when (_dispatcher.HasShutdownStarted || _dispatcher.HasShutdownFinished)
            {
            }
        }

        public void Invoke(Action action)
        {
            ArgumentNullException.ThrowIfNull(action);

            if (_dispatcher.HasShutdownStarted || _dispatcher.HasShutdownFinished)
            {
                return;
            }

            if (_dispatcher.CheckAccess())
            {
                action();
                return;
            }

            try
            {
                _dispatcher.Invoke(action, DispatcherPriority.Normal);
            }
            catch (TaskCanceledException) when (_dispatcher.HasShutdownStarted || _dispatcher.HasShutdownFinished)
            {
            }
        }
    }
}
