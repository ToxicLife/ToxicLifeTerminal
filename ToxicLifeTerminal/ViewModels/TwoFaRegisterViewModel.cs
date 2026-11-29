using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using QRCoder;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Media.Imaging;
using ToxicLifeTerminal.Models.Auth;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.ViewModels
{
    public sealed partial class TwoFaRegisterViewModel : ObservableObject, ISensitiveViewModel, IDisposable
    {
        private readonly IAuthService _authService;
        private readonly INavigationService _navigationService;
        private SensitiveBuffer? _setupTokenBuffer;
        private int _disposed;

        [ObservableProperty] private BitmapImage? _qrCodeImage;
        [ObservableProperty] private string _manualSecretKey = string.Empty;
        [ObservableProperty] private bool _isManualKeyVisible;
        [ObservableProperty] private string? _errorMessage;

        [ObservableProperty]
        [NotifyPropertyChangedFor(nameof(IsNotBusy))]
        private bool _isBusy;

        public bool IsNotBusy => !IsBusy;

        public TwoFaRegisterViewModel(
            IAuthService authService,
            INavigationService navigationService)
        {
            _authService = authService ?? throw new ArgumentNullException(nameof(authService));
            _navigationService = navigationService ?? throw new ArgumentNullException(nameof(navigationService));
        }

        public void Initialize(RegisterStep1Result setupResult)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            ArgumentNullException.ThrowIfNull(setupResult);

            if (setupResult.SetupToken is null || setupResult.SetupToken.Length == 0 ||
                setupResult.TotpUri is null || setupResult.TotpUri.Length == 0 ||
                setupResult.ManualSecretKey is null || setupResult.ManualSecretKey.Length == 0)
            {
                throw new CryptographicException("Invalid 2FA registration setup data.");
            }

            ((IDisposable?)_setupTokenBuffer)?.Dispose();
            _setupTokenBuffer = SensitiveBuffer.FromReadOnlySpan(setupResult.SetupToken.Span);

            if (setupResult.ManualSecretKey.Length > 256)
            {
                throw new CryptographicException("Manual secret key exceeds maximum allowed length.");
            }

            ManualSecretKey = Encoding.UTF8.GetString(setupResult.ManualSecretKey.Span);
            QrCodeImage = GenerateQrBitmapFromBuffer(setupResult.TotpUri);
        }

        [RelayCommand]
        private void ToggleManualKey() => IsManualKeyVisible = !IsManualKeyVisible;

        public async Task Confirm2FaAsync(SensitiveBuffer totpBuffer)
        {
            if (IsBusy || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (totpBuffer is null || !IsValidSixDigitUtf8Code(totpBuffer.Span))
            {
                ErrorMessage = "Введите 6-значный код из приложения.";
                return;
            }

            if (_setupTokenBuffer is null || _setupTokenBuffer.Length == 0)
            {
                ErrorMessage = "Ошибка сессии регистрации. Повторите попытку.";
                return;
            }

            IsBusy = true;
            ErrorMessage = null;

            try
            {
                AuthResult result = await _authService.ConfirmRegistration2FaAsync(
                    _setupTokenBuffer.Memory,
                    totpBuffer.Memory);

                if (result.Status == AuthFlowStatus.Success)
                {
                    ClearSensitiveUiState();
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
        private async Task CancelToLoginAsync()
        {
            if (IsBusy || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            ClearSensitiveUiState();
            ErrorMessage = null;
            await _navigationService.NavigateToLoginAsync(CancellationToken.None);
        }

        private static BitmapImage GenerateQrBitmapFromBuffer(SensitiveBuffer uriBuffer)
        {
            if (uriBuffer.Length > 2048)
            {
                throw new CryptographicException("TOTP URI exceeds maximum allowed length.");
            }

            string tempUri = Encoding.UTF8.GetString(uriBuffer.Span);

            using var qrGenerator = new QRCodeGenerator();
            using var qrData = qrGenerator.CreateQrCode(tempUri, QRCodeGenerator.ECCLevel.Q);
            using var pngQr = new PngByteQRCode(qrData);

            byte[] pngBytes = pngQr.GetGraphic(10);
            try
            {
                var bitmap = new BitmapImage();
                using (var ms = new MemoryStream(pngBytes, writable: false))
                {
                    bitmap.BeginInit();
                    bitmap.CacheOption = BitmapCacheOption.OnLoad;
                    bitmap.StreamSource = ms;
                    bitmap.EndInit();
                }
                bitmap.Freeze();
                return bitmap;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pngBytes);
            }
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

        private void ClearSensitiveUiState()
        {
            QrCodeImage = null;
            ManualSecretKey = string.Empty;
            IsManualKeyVisible = false;

            ((IDisposable?)_setupTokenBuffer)?.Dispose();
            _setupTokenBuffer = null;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            ClearSensitiveUiState();
        }
    }
}
