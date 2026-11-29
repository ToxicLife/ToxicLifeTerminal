using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Security.Cryptography;
using ToxicLifeTerminal.Models.Auth;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Network;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.ViewModels
{
    public sealed partial class TwoFaLoginViewModel : ObservableObject, ISensitiveViewModel, IDisposable
    {
        private const int MaxChallengeTokenBytes = 4096;

        private readonly IAuthService _authService;
        private readonly INavigationService _navigationService;
        private byte[]? _pinnedChallengeToken;
        private int _disposed;

        [ObservableProperty] private string? _errorMessage;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(IsNotBusy))]
        private bool _isBusy;

        public bool IsNotBusy => !IsBusy;

        public TwoFaLoginViewModel(
            IAuthService authService,
            INavigationService navigationService)
        {
            _authService = authService ?? throw new ArgumentNullException(nameof(authService));
            _navigationService = navigationService ?? throw new ArgumentNullException(nameof(navigationService));
        }

        public void Initialize(ReadOnlySpan<byte> challengeToken)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (challengeToken.IsEmpty || challengeToken.Length > MaxChallengeTokenBytes)
            {
                throw new CryptographicException("Invalid challenge token length.");
            }

            ClearChallengeToken();

            byte[] copy = GC.AllocateArray<byte>(challengeToken.Length, pinned: true);
            challengeToken.CopyTo(copy);
            _pinnedChallengeToken = copy;
        }

        public async Task VerifyTotpAsync(SensitiveBuffer totpBuffer)
        {
            if (IsBusy || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (totpBuffer is null || !IsValidSixDigitUtf8Code(totpBuffer.Span))
            {
                ErrorMessage = "Введите 6-значный код.";
                return;
            }

            if (_pinnedChallengeToken is null || _pinnedChallengeToken.Length == 0)
            {
                ErrorMessage = "Сессия проверки устарела. Выполните вход заново.";
                return;
            }

            IsBusy = true;
            ErrorMessage = null;

            try
            {
                AuthResult result = await _authService.LoginStep2Async(
                    _pinnedChallengeToken,
                    totpBuffer.Memory);

                if (result.Status == AuthFlowStatus.Success)
                {
                    ClearChallengeToken();
                    await _navigationService.NavigateToChartAsync(CancellationToken.None);
                }
                else
                {
                    ErrorMessage = result.ErrorMessage;
                }
            }
            finally
            {
                IsBusy = false;
            }
        }

        [RelayCommand]
        private async Task BackToLoginAsync()
        {
            if (IsBusy || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            ClearChallengeToken();
            ErrorMessage = null;
            await _navigationService.NavigateToLoginAsync(CancellationToken.None);
        }

        private static bool IsValidSixDigitUtf8Code(ReadOnlySpan<byte> span)
        {
            int start = 0;
            while (start < span.Length && span[start] <= 0x20) start++;

            int end = span.Length - 1;
            while (end >= start && span[end] <= 0x20) end--;

            ReadOnlySpan<byte> trimmed = span[start..(end + 1)];
            if (trimmed.Length != 6)
            {
                return false;
            }

            foreach (byte b in trimmed)
            {
                if (b is < (byte)'0' or > (byte)'9')
                {
                    return false;
                }
            }

            return true;
        }

        private void ClearChallengeToken()
        {
            byte[]? token = Interlocked.Exchange(ref _pinnedChallengeToken, null);
            if (token is not null)
            {
                CryptographicOperations.ZeroMemory(token);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            ClearChallengeToken();
        }
    }
}
