using ToxicLifeTerminal.Models.Auth;

namespace ToxicLifeTerminal.Services.Network.Interfaces
{
    public interface IAuthService
    {
        Task<bool> TryRestoreAndRotateSessionAsync(CancellationToken ct = default);

        Task<LoginStep1Result> LoginStep1Async(
            ReadOnlyMemory<byte> emailUtf8,
            ReadOnlyMemory<byte> passwordUtf8,
            CancellationToken ct = default);

        Task<AuthResult> LoginStep2Async(
            ReadOnlyMemory<byte> challengeTokenUtf8,
            ReadOnlyMemory<byte> totpCodeUtf8,
            CancellationToken ct = default);

        Task<RegisterStep1Result> RegisterStep1Async(
            ReadOnlyMemory<byte> emailUtf8,
            ReadOnlyMemory<byte> passwordUtf8,
            CancellationToken ct = default);

        Task<AuthResult> ConfirmRegistration2FaAsync(
            ReadOnlyMemory<byte> setupTokenUtf8,
            ReadOnlyMemory<byte> totpCodeUtf8,
            CancellationToken ct = default);

        Task LogoutAsync(CancellationToken ct = default);
    }
}
