using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security.Interfaces;
using ToxicLifeTerminal.Models.Auth;
using ToxicLifeTerminal.Services.Security.Memory;
using ToxicLifeTerminal.Services.Security.Serialization;

namespace ToxicLifeTerminal.Services.Network
{
    public sealed class AuthService : IAuthService
    {
        private const int ExpectedSessionBlobLength = 48;
        private const int MaxAuthResponseBytes = 16 * 1024;

        private readonly HttpClient _httpClient;
        private readonly ITokenStorageService _tokenStorage;
        private readonly ISessionStateNotifier _sessionNotifier;

        public AuthService(
            HttpClient httpClient,
            ITokenStorageService tokenStorage,
            ISessionStateNotifier sessionNotifier)
        {
            _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
            _tokenStorage = tokenStorage ?? throw new ArgumentNullException(nameof(tokenStorage));
            _sessionNotifier = sessionNotifier ?? throw new ArgumentNullException(nameof(sessionNotifier));
        }

        public async Task<bool> TryRestoreAndRotateSessionAsync(CancellationToken ct = default)
        {
            if (!_tokenStorage.HasToken())
                return false;

            try
            {
                using var response = await _httpClient.PostAsync("api/v1/auth/rotate", content: null, ct).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                    {
                        await _tokenStorage.DeleteTokenAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    return false;
                }

                return await SaveBinarySessionFromResponseAsync(response, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                return false;
            }
        }

        public async Task<LoginStep1Result> LoginStep1Async(
            ReadOnlyMemory<byte> emailUtf8,
            ReadOnlyMemory<byte> passwordUtf8,
            CancellationToken ct = default)
        {
            if (emailUtf8.IsEmpty || passwordUtf8.IsEmpty)
            {
                return new LoginStep1Result(AuthFlowStatus.ValidationError, errorMessage: "Email and password are required.");
            }

            try
            {
                int capacity = CalculateJsonCapacity(emailUtf8.Length, passwordUtf8.Length);
                using var jsonPayload = SensitiveBuffer.Allocate(capacity);
                int jsonLength = SecureJsonCodec.SerializeCredentials(emailUtf8.Span, passwordUtf8.Span, jsonPayload);

                using var request = CreateAnonymousPost("api/v1/auth/login", jsonPayload.Memory[..jsonLength]);
                using var response = await _httpClient.SendAsync(request, ct).ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    var err = MapError(response.StatusCode);
                    return new LoginStep1Result(err.Status, errorMessage: err.ErrorMessage);
                }

                using var rawResponse = SensitiveBuffer.Allocate(MaxAuthResponseBytes);
                int bytesRead = await SecureJsonCodec.ReadResponseAsync(response, rawResponse, ct).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    return new LoginStep1Result(AuthFlowStatus.ServerError, errorMessage: "Empty server response.");
                }

                var challengeToken = SecureJsonCodec.ExtractField(rawResponse.Span[..bytesRead], "challengeToken"u8);
                var step1Result = new LoginStep1Result(AuthFlowStatus.TwoFactorRequired, challengeToken: challengeToken);

                if (challengeToken is null || challengeToken.Length == 0)
                {
                    step1Result.Dispose();
                    return new LoginStep1Result(AuthFlowStatus.ServerError, errorMessage: "Invalid server response.");
                }

                return step1Result;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                return new LoginStep1Result(AuthFlowStatus.NetworkError, errorMessage: "Network error or request timeout.");
            }
            catch (JsonException)
            {
                return new LoginStep1Result(AuthFlowStatus.ServerError, errorMessage: "Invalid response format from server.");
            }
        }

        public async Task<AuthResult> LoginStep2Async(
            ReadOnlyMemory<byte> challengeTokenUtf8,
            ReadOnlyMemory<byte> totpCodeUtf8,
            CancellationToken ct = default)
        {
            if (challengeTokenUtf8.IsEmpty || totpCodeUtf8.IsEmpty)
            {
                return new AuthResult(AuthFlowStatus.ValidationError, "Invalid 2FA code.");
            }

            int capacity = CalculateJsonCapacity(challengeTokenUtf8.Length, totpCodeUtf8.Length);
            using var jsonPayload = SensitiveBuffer.Allocate(capacity);
            int jsonLength = SecureJsonCodec.SerializeTwoFactor(
                "challengeToken"u8,
                challengeTokenUtf8.Span,
                totpCodeUtf8.Span,
                jsonPayload);

            return await SendFinalAuthAsync("api/v1/auth/login/2fa", jsonPayload.Memory[..jsonLength], ct).ConfigureAwait(false);
        }

        public async Task<RegisterStep1Result> RegisterStep1Async(
    ReadOnlyMemory<byte> emailUtf8,
    ReadOnlyMemory<byte> passwordUtf8,
    CancellationToken ct = default)
        {
            if (emailUtf8.IsEmpty || passwordUtf8.IsEmpty)
            {
                return new RegisterStep1Result(AuthFlowStatus.ValidationError, errorMessage: "Email and password are required.");
            }

            try
            {
                int capacity = CalculateJsonCapacity(emailUtf8.Length, passwordUtf8.Length);
                using var jsonPayload = SensitiveBuffer.Allocate(capacity);
                int jsonLength = SecureJsonCodec.SerializeCredentials(emailUtf8.Span, passwordUtf8.Span, jsonPayload);

                using var request = CreateAnonymousPost("api/v1/auth/register", jsonPayload.Memory[..jsonLength]);
                using var response = await _httpClient.SendAsync(request, ct).ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    var err = MapError(response.StatusCode);
                    return new RegisterStep1Result(err.Status, errorMessage: err.ErrorMessage);
                }

                using var rawResponse = SensitiveBuffer.Allocate(MaxAuthResponseBytes);
                int bytesRead = await SecureJsonCodec.ReadResponseAsync(response, rawResponse, ct).ConfigureAwait(false);
                if (bytesRead == 0)
                {
                    return new RegisterStep1Result(AuthFlowStatus.ServerError, errorMessage: "Empty server response.");
                }

                ReadOnlySpan<byte> responseSpan = rawResponse.Span[..bytesRead];

                SensitiveBuffer? setupToken = null;
                SensitiveBuffer? totpUri = null;
                SensitiveBuffer? manualSecretKey = null;
                try
                {
                    setupToken = SecureJsonCodec.ExtractField(responseSpan, "setupToken"u8);
                    totpUri = SecureJsonCodec.ExtractField(responseSpan, "totpUri"u8);
                    manualSecretKey = SecureJsonCodec.ExtractField(responseSpan, "manualSecretKey"u8);

                    if (setupToken is null || setupToken.Length == 0 ||
                        totpUri is null || totpUri.Length == 0 ||
                        manualSecretKey is null || manualSecretKey.Length == 0)
                    {
                        return new RegisterStep1Result(AuthFlowStatus.ServerError, errorMessage: "Invalid 2FA setup response.");
                    }

                    var finalResult = new RegisterStep1Result(
                        AuthFlowStatus.TwoFactorRequired,
                        setupToken: setupToken,
                        totpUri: totpUri,
                        manualSecretKey: manualSecretKey);
                                        
                    setupToken = null;
                    totpUri = null;
                    manualSecretKey = null;

                    return finalResult;
                }
                finally
                {
                    (setupToken as IDisposable)?.Dispose();
                    (totpUri as IDisposable)?.Dispose();
                    (manualSecretKey as IDisposable)?.Dispose();
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                return new RegisterStep1Result(AuthFlowStatus.NetworkError, errorMessage: "Network error or request timeout.");
            }
            catch (JsonException)
            {
                return new RegisterStep1Result(AuthFlowStatus.ServerError, errorMessage: "Invalid response format from server.");
            }
        }

        public async Task<AuthResult> ConfirmRegistration2FaAsync(
            ReadOnlyMemory<byte> setupTokenUtf8,
            ReadOnlyMemory<byte> totpCodeUtf8,
            CancellationToken ct = default)
        {
            if (setupTokenUtf8.IsEmpty || totpCodeUtf8.IsEmpty)
            {
                return new AuthResult(AuthFlowStatus.ValidationError, "Invalid 2FA code.");
            }

            int capacity = CalculateJsonCapacity(setupTokenUtf8.Length, totpCodeUtf8.Length);
            using var jsonPayload = SensitiveBuffer.Allocate(capacity);
            int jsonLength = SecureJsonCodec.SerializeTwoFactor(
                "setupToken"u8,
                setupTokenUtf8.Span,
                totpCodeUtf8.Span,
                jsonPayload);
            return await SendFinalAuthAsync("api/v1/auth/register/2fa", jsonPayload.Memory[..jsonLength], ct).ConfigureAwait(false);
        }
        public async Task LogoutAsync(CancellationToken ct = default)
        {
            try
            {
                if (_tokenStorage.HasToken())
                {
                    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));
                    using var _ = await _httpClient.PostAsync("api/v1/auth/logout", content: null, timeoutCts.Token).ConfigureAwait(false);
                }
            }
            catch
            {
            }
            finally
            {
                await _tokenStorage.DeleteTokenAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }
        private async Task<AuthResult> SendFinalAuthAsync(string url, ReadOnlyMemory<byte> jsonPayload, CancellationToken ct)
        {
            try
            {
                using var request = CreateAnonymousPost(url, jsonPayload);
                using var response = await _httpClient.SendAsync(request, ct).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    return MapError(response.StatusCode);
                }
                bool saved = await SaveBinarySessionFromResponseAsync(response, ct).ConfigureAwait(false);
                return saved
                ? new AuthResult(AuthFlowStatus.Success)
                : new AuthResult(AuthFlowStatus.ServerError, "Failed to save session credentials.");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                return new AuthResult(AuthFlowStatus.NetworkError, "Network error or request timeout.");
            }
            catch (JsonException)
            {
                return new AuthResult(AuthFlowStatus.ServerError, "Invalid response format from server.");
            }
        }
        private async Task<bool> SaveBinarySessionFromResponseAsync(HttpResponseMessage response, CancellationToken ct)
        {
            using var rawResponse = SensitiveBuffer.Allocate(MaxAuthResponseBytes);
            int bytesRead = await SecureJsonCodec.ReadResponseAsync(response, rawResponse, ct).ConfigureAwait(false);
            if (bytesRead == 0) return false;

            using var decodedSessionBlob = SensitiveBuffer.Allocate(ExpectedSessionBlobLength);
            bool decoded = SecureJsonCodec.TryDecodeBase64Field(
                rawResponse.Span[..bytesRead],
                "sessionBlob"u8,
                decodedSessionBlob.DangerousGetWritableSpan());

            if (!decoded) return false;

            await _tokenStorage.SaveTokenAsync(decodedSessionBlob.Memory, ct).ConfigureAwait(false);
            _sessionNotifier.ResetSessionState();

            return true;
        }
        private static int CalculateJsonCapacity(int field1ByteLength, int field2ByteLength)
        {
            return 64 + (field1ByteLength * 6) + (field2ByteLength * 6);
        }
        private static HttpRequestMessage CreateAnonymousPost(string url, ReadOnlyMemory<byte> jsonPayload)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, url);
            request.Options.Set(AuthHttpHandler.SkipAuthKey, true);
            request.Content = new ReadOnlyMemoryContent(jsonPayload);
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json")
            {
                CharSet = "utf-8"
            };
            return request;
        }
        private static AuthResult MapError(HttpStatusCode statusCode) => statusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden =>
            new AuthResult(AuthFlowStatus.InvalidCredentials, "Invalid credentials or code."),
            HttpStatusCode.BadRequest or HttpStatusCode.Conflict =>
            new AuthResult(AuthFlowStatus.ValidationError, "Validation failed."),
            HttpStatusCode.TooManyRequests =>
            new AuthResult(AuthFlowStatus.RateLimited, "Too many attempts. Please try again later."),
            _ =>
            new AuthResult(AuthFlowStatus.ServerError, $"Server error ({(int)statusCode}).")
        };
    }
}
