using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ToxicLifeTerminal.Models.Auth;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Network;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.ViewModels
{
    public sealed partial class LoginViewModel : ObservableObject, ISensitiveViewModel
    {
        private readonly IAuthService _authService;
        private readonly INavigationService _navigationService;

        [ObservableProperty] private string? _errorMessage;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(IsNotBusy))]
        private bool _isBusy;

        public bool IsNotBusy => !IsBusy;

        public LoginViewModel(
            IAuthService authService,
            INavigationService navigationService)
        {
            _authService = authService ?? throw new ArgumentNullException(nameof(authService));
            _navigationService = navigationService ?? throw new ArgumentNullException(nameof(navigationService));
        }

        public async Task<bool> SubmitLoginAsync(SensitiveBuffer emailBuffer, SensitiveBuffer passwordBuffer)
        {
            if (IsBusy)
            {
                return false;
            }

            if (emailBuffer is null || emailBuffer.Length == 0 ||
                passwordBuffer is null || passwordBuffer.Length == 0)
            {
                ErrorMessage = "Введите почту и пароль.";
                return false;
            }

            IsBusy = true;
            ErrorMessage = null;

            try
            {
                using LoginStep1Result result = await _authService.LoginStep1Async(
                    emailBuffer.Memory,
                    passwordBuffer.Memory);

                if (result.Status == AuthFlowStatus.TwoFactorRequired &&
                    result.ChallengeToken is { Length: > 0 } challengeBuffer)
                {
                    byte[] pinnedChallenge = GC.AllocateArray<byte>(challengeBuffer.Length, pinned: true);
                    challengeBuffer.Span.CopyTo(pinnedChallenge);

                    await _navigationService.NavigateToTwoFaLoginAsync(pinnedChallenge, CancellationToken.None);
                    return true;
                }

                ErrorMessage = result.ErrorMessage;
                return false;
            }
            finally
            {
                IsBusy = false;
            }
        }

        [RelayCommand]
        private async Task GoToRegisterAsync()
        {
            if (IsBusy)
                return;

            ErrorMessage = null;
            await _navigationService.NavigateToRegisterAsync(CancellationToken.None);
        }
    }
}
