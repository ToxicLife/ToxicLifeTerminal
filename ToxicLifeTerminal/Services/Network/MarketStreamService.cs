using System.Buffers;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Network
{
    public sealed class MarketStreamService : IMarketStreamService
    {
        private const string AllowedHost = "toxicterminaltunnel.duckdns.org";
        private const int AllowedPort = 57793;
        private const int SessionIdLength = 16;
        private const int SecretKeyLength = 32;
        private const int ExpectedSessionBlobLength = SessionIdLength + SecretKeyLength;
        private const int MaxIncomingMessageBytes = 1024 * 1024;
        private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);
        private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(2);

        private readonly ITokenStorageService _tokenStorage;
        private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

        private ClientWebSocket? _webSocket;
        private CancellationTokenSource? _receiveCts;
        private Task? _receiveTask;
        private int _disposed;

        public event EventHandler<string>? MessageReceived;
        public event EventHandler<string>? ConnectionStateChanged;

        public MarketStreamService(ITokenStorageService tokenStorage)
        {
            _tokenStorage = tokenStorage ?? throw new ArgumentNullException(nameof(tokenStorage));
        }

        public async Task ConnectAsync(Uri wssUri, CancellationToken ct = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            ArgumentNullException.ThrowIfNull(wssUri);

            if (!IsTargetWssUriAllowed(wssUri))
            {
                throw new ArgumentException("Разрешено только защищенное соединение wss:// к доверенному домену.", nameof(wssUri));
            }

            await _lifecycleLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await DisconnectInternalAsync().ConfigureAwait(false);

                var ws = new ClientWebSocket();
                try
                {
                    ws.Options.HttpVersion = HttpVersion.Version11;
                    ws.Options.HttpVersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
                    ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
                    ws.Options.CollectHttpResponseDetails = true;

                    await AttachHmacHeadersAsync(ws, wssUri, ct).ConfigureAwait(false);

                    ConnectionStateChanged?.Invoke(this, "Подключение к потоку данных...");

                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    connectCts.CancelAfter(ConnectTimeout);

                    try
                    {
                        await ws.ConnectAsync(wssUri, connectCts.Token).ConfigureAwait(false);
                    }
                    catch (WebSocketException ex) when (ws.HttpStatusCode == HttpStatusCode.Forbidden)
                    {
                        throw new UnauthorizedAccessException("Подписка не активна или истекла.", ex);
                    }

                    _webSocket = ws;
                    ws = null;

                    ConnectionStateChanged?.Invoke(this, "Подключено (WSS)");

                    _receiveCts = new CancellationTokenSource();
                    _receiveTask = Task.Run(() => ReceiveLoopAsync(_webSocket, _receiveCts.Token), CancellationToken.None);
                }
                finally
                {
                    ws?.Dispose();
                }
            }
            finally
            {
                _lifecycleLock.Release();
            }
        }

        private async Task AttachHmacHeadersAsync(ClientWebSocket ws, Uri wssUri, CancellationToken ct)
        {
            string timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

            Span<byte> nonceBytes = stackalloc byte[16];
            RandomNumberGenerator.Fill(nonceBytes);
            string nonceHex = Convert.ToHexStringLower(nonceBytes);

            Span<byte> emptyHash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(ReadOnlySpan<byte>.Empty, emptyHash);
            string emptyBodyHashHex = Convert.ToHexStringLower(emptyHash);

            string canonicalRequest = $"GET\n{wssUri.PathAndQuery}\n{timestamp}\n{nonceHex}\n{emptyBodyHashHex}";
            int payloadByteCount = Encoding.UTF8.GetByteCount(canonicalRequest);
            byte[] payloadBuffer = ArrayPool<byte>.Shared.Rent(payloadByteCount);

            try
            {
                int writtenBytes = Encoding.UTF8.GetBytes(canonicalRequest, payloadBuffer);
                ReadOnlyMemory<byte> canonicalPayload = payloadBuffer.AsMemory(0, writtenBytes);

                var authHeaders = await _tokenStorage.UseDecryptedTokenAsync<(string SessionId, string Signature)?>(
                    sessionBlob =>
                    {
                        if (sessionBlob.Length != ExpectedSessionBlobLength)
                            return null;

                        string sessionId = new Guid(sessionBlob[..SessionIdLength]).ToString("N");
                        ReadOnlySpan<byte> secretKey = sessionBlob.Slice(SessionIdLength, SecretKeyLength);

                        Span<byte> macBuffer = stackalloc byte[HMACSHA256.HashSizeInBytes];
                        try
                        {
                            HMACSHA256.HashData(secretKey, canonicalPayload.Span, macBuffer);
                            string signatureHex = Convert.ToHexStringLower(macBuffer);
                            return (sessionId, signatureHex);
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(macBuffer);
                        }
                    },
                    fallbackValue: null,
                    ct: ct).ConfigureAwait(false);

                if (authHeaders is null)
                {
                    throw new InvalidOperationException("Отсутствует валидный токен сессии для подключения к WSS.");
                }

                ws.Options.SetRequestHeader("X-Session-Id", authHeaders.Value.SessionId);
                ws.Options.SetRequestHeader("X-Timestamp", timestamp);
                ws.Options.SetRequestHeader("X-Nonce", nonceHex);
                ws.Options.SetRequestHeader("X-Signature", authHeaders.Value.Signature);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadBuffer.AsSpan(0, payloadByteCount));
                ArrayPool<byte>.Shared.Return(payloadBuffer);
            }
        }

        private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(8192);
            using var ms = new MemoryStream(capacity: 8192);

            try
            {
                while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
                {
                    ms.SetLength(0);
                    ValueWebSocketReceiveResult result;

                    do
                    {
                        result = await ws.ReceiveAsync(buffer.AsMemory(), ct).ConfigureAwait(false);

                        if (result.MessageType == WebSocketMessageType.Close)
                        {
                            string reason = string.Equals(ws.CloseStatusDescription, "Subscription expired", StringComparison.OrdinalIgnoreCase)
                                ? "Подписка истекла"
                                : "Соединение закрыто сервером";

                            ConnectionStateChanged?.Invoke(this, reason);
                            return;
                        }

                        if (ms.Length + result.Count > MaxIncomingMessageBytes)
                        {
                            ConnectionStateChanged?.Invoke(this, "Превышен допустимый размер сообщения");
                            return;
                        }

                        ms.Write(buffer, 0, result.Count);
                    }
                    while (!result.EndOfMessage);

                    if (result.MessageType == WebSocketMessageType.Text && ms.Length > 0)
                    {
                        string message = Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
                        MessageReceived?.Invoke(this, message);
                    }
                }
            }
            catch (OperationCanceledException)
            { }
            catch (WebSocketException)
            {
                ConnectionStateChanged?.Invoke(this, "Соединение разорвано");
            }
            catch
            {
                ConnectionStateChanged?.Invoke(this, "Ошибка потока данных");
            }
            finally
            {
                Array.Clear(buffer, 0, buffer.Length);
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        public async Task DisconnectAsync()
        {
            await _lifecycleLock.WaitAsync().ConfigureAwait(false);
            try
            {
                await DisconnectInternalAsync().ConfigureAwait(false);
            }
            finally
            {
                _lifecycleLock.Release();
            }
        }

        private async Task DisconnectInternalAsync()
        {
            if (_webSocket is not null)
            {
                try
                {
                    if (_webSocket.State is WebSocketState.Open or WebSocketState.CloseReceived)
                    {
                        using var closeCts = new CancellationTokenSource(CloseTimeout);
                        await _webSocket.CloseOutputAsync(
                            WebSocketCloseStatus.NormalClosure,
                            "Client disconnect",
                            closeCts.Token).ConfigureAwait(false);
                    }
                }
                catch
                { }
            }

            if (_receiveCts is not null)
            {
                await _receiveCts.CancelAsync().ConfigureAwait(false);
                _receiveCts.Dispose();
                _receiveCts = null;
            }

            if (_receiveTask is not null)
            {
                try
                {
                    await _receiveTask.ConfigureAwait(false);
                }
                catch
                { }
                _receiveTask = null;
            }

            if (_webSocket is not null)
            {
                _webSocket.Dispose();
                _webSocket = null;
            }
        }

        private static bool IsTargetWssUriAllowed(Uri wssUri)
        {
            if (!wssUri.IsAbsoluteUri) return false;

            return string.Equals(wssUri.Scheme, Uri.UriSchemeWss, StringComparison.OrdinalIgnoreCase)
                && string.Equals(wssUri.Host, AllowedHost, StringComparison.OrdinalIgnoreCase)
                && wssUri.Port == AllowedPort;
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

            await DisconnectAsync().ConfigureAwait(false);
            _lifecycleLock.Dispose();
        }
    }
}
