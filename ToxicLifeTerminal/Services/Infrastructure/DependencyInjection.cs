using Microsoft.Extensions.DependencyInjection;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ToxicLifeTerminal.Services.Infrastructure.Interfaces;
using ToxicLifeTerminal.Services.Network;
using ToxicLifeTerminal.Services.Network.Interfaces;
using ToxicLifeTerminal.Services.Security;
using ToxicLifeTerminal.Services.Security.Interfaces;
using ToxicLifeTerminal.ViewModels;

namespace ToxicLifeTerminal.Services.Infrastructure
{
    public static class DependencyInjection
    {
        private static readonly HashSet<string> PinnedPublicKeyHashes = new(StringComparer.OrdinalIgnoreCase)
        {
            "1YB3d0gNUFhd1h+chjhHY6+RrBkJyl0TVbJQROxGUqU="
        };
        public static void ConfigureServices(IServiceCollection services, IDeviceContextProvider deviceContextProvider)
        {
            ArgumentNullException.ThrowIfNull(services);
            ArgumentNullException.ThrowIfNull(deviceContextProvider);

            services.AddSingleton(deviceContextProvider);
            services.AddSingleton<ITokenKeyStore, TokenKeyStore>();
            services.AddSingleton<IDataEncryptionService, DataEncryptionService>();
            services.AddSingleton<ITokenStorageService, TokenStorageService>();
            services.AddSingleton<ISessionStateNotifier, SessionStateNotifier>();
            services.AddSingleton<INavigationService, NavigationService>();
            services.AddSingleton<IUiDispatcher, WpfUiDispatcher>();

            services.AddTransient<AuthHttpHandler>();

            services.AddHardenedHttpClient<IAuthService, AuthService>(
                baseAddress: "https://toxicterminaltunnel.duckdns.org:57793",
                timeoutSeconds: 15,
                maxResponseBytes: 1024 * 1024)
            .AddHttpMessageHandler<AuthHttpHandler>();

            services.AddSingleton<IMarketStreamService, MarketStreamService>();

            services.AddSingleton<MainViewModel>();
            services.AddScoped<LoginViewModel>();
            services.AddScoped<RegisterViewModel>();
            services.AddScoped<TwoFaRegisterViewModel>();
            services.AddScoped<TwoFaLoginViewModel>();
            services.AddScoped<ChartViewModel>();
        }

        public static IHttpClientBuilder AddHardenedHttpClient<TClient, TImplementation>(
            this IServiceCollection services,
            string baseAddress,
            int timeoutSeconds = 15,
            long maxResponseBytes = 2 * 1024 * 1024)
            where TClient : class
            where TImplementation : class, TClient
        {
            return services.AddHttpClient<TClient, TImplementation>(client =>
            {
                client.BaseAddress = new Uri(baseAddress, UriKind.Absolute);
                client.Timeout = TimeSpan.FromSeconds(timeoutSeconds);
                client.MaxResponseContentBufferSize = maxResponseBytes;
                client.DefaultRequestVersion = HttpVersion.Version20;
                client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
                client.DefaultRequestHeaders.UserAgent.Clear();
            })
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
            {
                SslOptions = new SslClientAuthenticationOptions
                {
                    EnabledSslProtocols = SslProtocols.None,
                    CertificateRevocationCheckMode = X509RevocationMode.Online,
                    AllowRenegotiation = false,
                    RemoteCertificateValidationCallback = ValidateServerCertificate
                },
                AllowAutoRedirect = false,
                UseCookies = false,
                UseProxy = false,
                MaxConnectionsPerServer = 4,
                MaxResponseHeadersLength = 16,
                ConnectTimeout = TimeSpan.FromSeconds(5),
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1)
            });
        }

        private static bool ValidateServerCertificate(
            object sender,
            X509Certificate? certificate,
            X509Chain? chain,
            SslPolicyErrors sslPolicyErrors)
        {
            if (sslPolicyErrors != SslPolicyErrors.None || certificate is null)
            {
                return false;
            }

            using var cert2 = certificate as X509Certificate2 ?? new X509Certificate2(certificate);
            byte[] spkiBytes = cert2.PublicKey.ExportSubjectPublicKeyInfo();

            Span<byte> hashBuffer = stackalloc byte[32];
            SHA256.HashData(spkiBytes, hashBuffer);
            string spkiHashBase64 = Convert.ToBase64String(hashBuffer);

            return PinnedPublicKeyHashes.Contains(spkiHashBase64);
        }
    }
}
