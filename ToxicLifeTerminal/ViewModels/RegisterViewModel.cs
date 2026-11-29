using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using System.Security.Cryptography;
using System.Text;
using ToxicLifeTerminal.Models.Auth;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.ViewModels
{
    public sealed partial class RegisterViewModel : ObservableObject, ISensitiveViewModel
    {
        private const int MinPasswordLength = 16;

        private readonly IAuthService _authService;
        private readonly INavigationService _navigationService;

        [ObservableProperty] private string? _errorMessage;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(IsNotBusy))]
        private bool _isBusy;

        public bool IsNotBusy => !IsBusy;

        public RegisterViewModel(
            IAuthService authService,
            INavigationService navigationService)
        {
            _authService = authService ?? throw new ArgumentNullException(nameof(authService));
            _navigationService = navigationService ?? throw new ArgumentNullException(nameof(navigationService));
        }

        public async Task<bool> SubmitRegistrationAsync(
            SensitiveBuffer emailBuffer,
            SensitiveBuffer passwordBuffer,
            SensitiveBuffer confirmBuffer)
        {
            if (IsBusy)
            {
                return false;
            }

            if (emailBuffer is null || !IsValidEmailUtf8(emailBuffer.Span))
            {
                ErrorMessage = "Введите корректный адрес почты.";
                return false;
            }

            if (passwordBuffer is null || confirmBuffer is null)
            {
                ErrorMessage = "Введите пароль и его подтверждение.";
                return false;
            }

            int charCount = Encoding.UTF8.GetCharCount(passwordBuffer.Span);
            if (charCount < MinPasswordLength)
            {
                ErrorMessage = $"Пароль должен содержать минимум {MinPasswordLength} символов.";
                return false;
            }

            if (!CryptographicOperations.FixedTimeEquals(passwordBuffer.Span, confirmBuffer.Span))
            {
                ErrorMessage = "Пароли не совпадают.";
                return false;
            }

            IsBusy = true;
            ErrorMessage = null;

            try
            {
                var result = await _authService.RegisterStep1Async(
                    emailBuffer.Memory,
                    passwordBuffer.Memory);

                if (result.Status == AuthFlowStatus.TwoFactorRequired)
                {
                    await _navigationService.NavigateToTwoFaRegisterAsync(result, CancellationToken.None);
                    return true;
                }

                try
                {
                    ErrorMessage = result.ErrorMessage;
                    return false;
                }
                finally
                {
                    result.Dispose();
                }
            }
            finally
            {
                IsBusy = false;
            }
        }

        private static bool IsValidEmailUtf8(ReadOnlySpan<byte> emailSpan)
        {
            int start = 0;
            while (start < emailSpan.Length && emailSpan[start] <= 0x20) start++;

            int end = emailSpan.Length - 1;
            while (end >= start && emailSpan[end] <= 0x20) end--;

            ReadOnlySpan<byte> trimmed = emailSpan[start..(end + 1)];
            if (trimmed.Length is < 5 or > 256)
            {
                return false;
            }

            int atIndex = trimmed.IndexOf((byte)'@');
            if (atIndex <= 0 || atIndex >= trimmed.Length - 3)
            {
                return false;
            }

            if (trimmed[(atIndex + 1)..].IndexOf((byte)'@') >= 0 || trimmed.IndexOf((byte)' ') >= 0)
            {
                return false;
            }

            int dotIndex = trimmed[(atIndex + 1)..].IndexOf((byte)'.');
            return dotIndex > 0 && (atIndex + 1 + dotIndex) < trimmed.Length - 1;
        }

        [RelayCommand]
        private async Task GoToLoginAsync()
        {
            if (IsBusy)
                return;

            ErrorMessage = null;
            await _navigationService.NavigateToLoginAsync(CancellationToken.None);
        }
    }
}
