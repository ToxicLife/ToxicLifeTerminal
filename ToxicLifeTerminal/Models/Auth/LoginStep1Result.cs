using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.Models.Auth
{
    public sealed class LoginStep1Result : IDisposable
    {
        private readonly SensitiveBuffer? _challengeToken;
        private int _disposed;

        public AuthFlowStatus Status { get; }
        public string? ErrorMessage { get; }

        public SensitiveBuffer? ChallengeToken
        {
            get
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _challengeToken;
            }
        }

        public LoginStep1Result(
            AuthFlowStatus status,
            SensitiveBuffer? challengeToken = null,
            string? errorMessage = null)
        {
            if (status == AuthFlowStatus.TwoFactorRequired && (challengeToken is null || challengeToken.Length == 0))
            {
                (challengeToken as IDisposable)?.Dispose();
                throw new ArgumentException("ChallengeToken is required when status is TwoFactorRequired.", nameof(challengeToken));
            }

            Status = status;
            _challengeToken = challengeToken;
            ErrorMessage = errorMessage;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            (_challengeToken as IDisposable)?.Dispose();
        }
    }
}
