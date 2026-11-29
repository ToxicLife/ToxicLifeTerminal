namespace ToxicLifeTerminal.Services.Security.Interfaces
{
    public delegate T TokenSpanFunc<out T>(ReadOnlySpan<byte> tokenBytes);

    public interface ITokenStorageService : IDisposable
    {
        bool HasToken();
        Task SaveTokenAsync(ReadOnlyMemory<byte> tokenBytes, CancellationToken ct = default);
        Task<T> UseDecryptedTokenAsync<T>(TokenSpanFunc<T> action, T fallbackValue, CancellationToken ct = default);
        Task DeleteTokenAsync(CancellationToken ct = default);
    }
}
