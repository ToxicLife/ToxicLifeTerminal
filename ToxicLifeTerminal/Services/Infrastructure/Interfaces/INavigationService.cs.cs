using CommunityToolkit.Mvvm.ComponentModel;
using ToxicLifeTerminal.Models.Auth;

namespace ToxicLifeTerminal.Services.Infrastructure.Interfaces
{
    public interface INavigationService : IDisposable
    {
        ObservableObject? CurrentViewModel { get; }
        event Func<ObservableObject?, Task>? CurrentViewModelChangedAsync;

        Task NavigateToLoginAsync(CancellationToken ct);
        Task NavigateToTwoFaLoginAsync(byte[] challengeTokenBytes, CancellationToken ct);
        Task NavigateToRegisterAsync(CancellationToken ct);
        Task NavigateToTwoFaRegisterAsync(RegisterStep1Result setupResult, CancellationToken ct);
        Task NavigateToChartAsync(CancellationToken ct);
        Task ClearAsync(CancellationToken ct);
    }
}
