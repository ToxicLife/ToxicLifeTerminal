using System.Buffers;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Network
{
    public sealed class AuthHttpHandler : DelegatingHandler
    {
        public static readonly HttpRequestOptionsKey<bool> SkipAuthKey = new("SkipAuth");

        private const int SessionIdLength = 16;
        private const int SecretKeyLength = 32;
        private const int ExpectedSessionBlobLength = SessionIdLength + SecretKeyLength;
        private const long MaxRequestBodyBytes = 1024 * 1024;

        private readonly string _allowedHost;
        private readonly int _allowedPort;
        private readonly ITokenStorageService _tokenStorage;
        private readonly ISessionStateNotifier _sessionNotifier;
        private int _isExpiringSession;

        public AuthHttpHandler(
            ITokenStorageService tokenStorage,
            ISessionStateNotifier sessionNotifier,
            string allowedHost = "toxicterminaltunnel.duckdns.org",
            int allowedPort = 57793)
        {
            _tokenStorage = tokenStorage ?? throw new ArgumentNullException(nameof(tokenStorage));
            _sessionNotifier = sessionNotifier ?? throw new ArgumentNullException(nameof(sessionNotifier));

            if (string.IsNullOrWhiteSpace(allowedHost))
                throw new ArgumentException("Allowed host cannot be empty.", nameof(allowedHost));

            _allowedHost = allowedHost;
            _allowedPort = allowedPort;
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(request);

            ClearAuthHeaders(request);

            bool skipAuth = request.Options.TryGetValue(SkipAuthKey, out bool skip) && skip;

            if (!IsTargetUriAllowed(request.RequestUri))
            {
                throw new SecurityException("Blocked outbound request to an untrusted URI.");
            }

            if (!skipAuth && _tokenStorage.HasToken())
            {
                await AttachHmacSignatureAsync(request, cancellationToken).ConfigureAwait(false);
            }

            HttpResponseMessage response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);

            if (!skipAuth && response.StatusCode == HttpStatusCode.Unauthorized && _tokenStorage.HasToken())
            {
                if (Interlocked.Exchange(ref _isExpiringSession, 1) == 0)
                {
                    try
                    {
                        await _tokenStorage.DeleteTokenAsync(CancellationToken.None).ConfigureAwait(false);
                        _sessionNotifier.NotifySessionExpired();
                    }
                    finally
                    {
                        Volatile.Write(ref _isExpiringSession, 0);
                    }
                }
            }

            return response;
        }

        private async Task AttachHmacSignatureAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string bodyHashHex = await ComputeBodyHashHexAsync(request.Content, ct).ConfigureAwait(false);
            string timestamp = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

            Span<byte> nonceBytes = stackalloc byte[16];
            RandomNumberGenerator.Fill(nonceBytes);
            string nonceHex = Convert.ToHexStringLower(nonceBytes);

            string method = request.Method.Method.ToUpperInvariant();
            string pathAndQuery = request.RequestUri!.PathAndQuery;
            string canonicalRequest = $"{method}\n{pathAndQuery}\n{timestamp}\n{nonceHex}\n{bodyHashHex}";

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

                        var sessionId = new Guid(sessionBlob[..SessionIdLength]).ToString("N");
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
                    throw new SecurityException("Failed to compute request authentication signature.");
                }

                if (!request.Headers.TryAddWithoutValidation("X-Session-Id", authHeaders.Value.SessionId) ||
                    !request.Headers.TryAddWithoutValidation("X-Timestamp", timestamp) ||
                    !request.Headers.TryAddWithoutValidation("X-Nonce", nonceHex) ||
                    !request.Headers.TryAddWithoutValidation("X-Signature", authHeaders.Value.Signature))
                {
                    throw new SecurityException("Failed to attach authentication headers.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadBuffer.AsSpan(0, payloadByteCount));
                ArrayPool<byte>.Shared.Return(payloadBuffer);
            }
        }

        private static async Task<string> ComputeBodyHashHexAsync(HttpContent? content, CancellationToken ct)
        {
            if (content is null)
            {
                return ComputeEmptyBodyHashHex();
            }

            await content.LoadIntoBufferAsync(MaxRequestBodyBytes).ConfigureAwait(false);
            await using Stream stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);

            if (stream.CanSeek)
            {
                stream.Position = 0;
            }

            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] chunk = ArrayPool<byte>.Shared.Rent(4096);
            long totalRead = 0;

            try
            {
                int bytesRead;
                while ((bytesRead = await stream.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
                {
                    totalRead += bytesRead;
                    if (totalRead > MaxRequestBodyBytes)
                    {
                        throw new SecurityException("Outbound request body exceeds maximum allowed size.");
                    }

                    hasher.AppendData(chunk.AsSpan(0, bytesRead));
                }

                return FinalizeHashHex(hasher);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(chunk);
                ArrayPool<byte>.Shared.Return(chunk);

                if (stream.CanSeek)
                {
                    stream.Position = 0;
                }
            }
        }

        private static string ComputeEmptyBodyHashHex()
        {
            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            SHA256.HashData(ReadOnlySpan<byte>.Empty, hash);
            return Convert.ToHexStringLower(hash);
        }

        private static string FinalizeHashHex(IncrementalHash hasher)
        {
            Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
            if (!hasher.TryGetHashAndReset(hash, out _))
            {
                throw new CryptographicException("Failed to finalize request body hash.");
            }
            return Convert.ToHexStringLower(hash);
        }

        private static void ClearAuthHeaders(HttpRequestMessage request)
        {
            request.Headers.Remove("Authorization");
            request.Headers.Remove("X-Session-Id");
            request.Headers.Remove("X-Timestamp");
            request.Headers.Remove("X-Nonce");
            request.Headers.Remove("X-Signature");
        }

        private bool IsTargetUriAllowed(Uri? requestUri)
        {
            if (requestUri is null || !requestUri.IsAbsoluteUri)
                return false;

            return string.Equals(requestUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                   && requestUri.Port == _allowedPort
                   && string.IsNullOrEmpty(requestUri.UserInfo)
                   && string.Equals(requestUri.IdnHost, _allowedHost, StringComparison.OrdinalIgnoreCase);
        }
    }
}
