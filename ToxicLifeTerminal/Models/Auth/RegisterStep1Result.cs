using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.Models.Auth
{
    public sealed class RegisterStep1Result : IDisposable
    {
        private readonly SensitiveBuffer? _setupToken;
        private readonly SensitiveBuffer? _totpUri;
        private readonly SensitiveBuffer? _manualSecretKey;
        private int _disposed;

        public AuthFlowStatus Status { get; }
        public string? ErrorMessage { get; }

        public SensitiveBuffer? SetupToken
        {
            get
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _setupToken;
            }
        }

        public SensitiveBuffer? TotpUri
        {
            get
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _totpUri;
            }
        }

        public SensitiveBuffer? ManualSecretKey
        {
            get
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _manualSecretKey;
            }
        }

        public RegisterStep1Result(
            AuthFlowStatus status,
            SensitiveBuffer? setupToken = null,
            SensitiveBuffer? totpUri = null,
            SensitiveBuffer? manualSecretKey = null,
            string? errorMessage = null)
        {
            if (status == AuthFlowStatus.TwoFactorRequired &&
                (setupToken is null || setupToken.Length == 0 ||
                 totpUri is null || totpUri.Length == 0 ||
                 manualSecretKey is null || manualSecretKey.Length == 0))
            {
                (setupToken as IDisposable)?.Dispose();
                (totpUri as IDisposable)?.Dispose();
                (manualSecretKey as IDisposable)?.Dispose();
                throw new ArgumentException("All 2FA setup buffers are required when status is TwoFactorRequired.");
            }

            Status = status;
            _setupToken = setupToken;
            _totpUri = totpUri;
            _manualSecretKey = manualSecretKey;
            ErrorMessage = errorMessage;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            (_setupToken as IDisposable)?.Dispose();
            (_totpUri as IDisposable)?.Dispose();
            (_manualSecretKey as IDisposable)?.Dispose();
        }
    }
}
