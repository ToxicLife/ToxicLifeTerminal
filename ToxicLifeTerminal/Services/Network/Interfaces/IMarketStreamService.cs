namespace ToxicLifeTerminal.Services.Network.Interfaces
{
    public interface IMarketStreamService : IAsyncDisposable
    {
        event EventHandler<string>? MessageReceived;
        event EventHandler<string>? ConnectionStateChanged;
        Task ConnectAsync(Uri wssUri, CancellationToken ct = default);
        Task DisconnectAsync();
    }
}
