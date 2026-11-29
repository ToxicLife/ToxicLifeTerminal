using System.Security.Cryptography;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Security
{
    public sealed class DataEncryptionService : IDataEncryptionService
    {
        private const int MaxAllowedEncryptedSize = 64 * 1024;
        private static readonly byte[] DpapiDomainSeparator = "DpapiTokenEncryption_v1"u8.ToArray();
        private readonly ITokenKeyStore _keyStore;
        private readonly IDeviceContextProvider _deviceContextProvider;

        public DataEncryptionService(ITokenKeyStore keyStore, IDeviceContextProvider deviceContext)
        {
            _keyStore = keyStore ?? throw new ArgumentNullException(nameof(keyStore));
            _deviceContextProvider = deviceContext ?? throw new ArgumentNullException(nameof(deviceContext));
        }

        public byte[] EncryptBytes(ReadOnlySpan<byte> plainBytes)
        {
            if (plainBytes.IsEmpty)
                return [];

            byte[]? deviceContext = null;
            Span<byte> derivedContext = stackalloc byte[HMACSHA256.HashSizeInBytes];

            try
            {
                deviceContext = _deviceContextProvider.GetDeviceContext();
                HMACSHA256.HashData(DpapiDomainSeparator, deviceContext, derivedContext);

                return _keyStore.ProtectData(plainBytes, derivedContext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derivedContext);
                if (deviceContext is not null)
                {
                    CryptographicOperations.ZeroMemory(deviceContext);
                }
            }
        }

        public byte[] DecryptBytes(ReadOnlySpan<byte> encryptedBytes)
        {
            if (encryptedBytes.IsEmpty)
                return [];

            if (encryptedBytes.Length > MaxAllowedEncryptedSize)
            {
                throw new CryptographicException("Encrypted payload exceeds maximum allowed size.");
            }

            byte[]? deviceContext = null;
            Span<byte> derivedContext = stackalloc byte[HMACSHA256.HashSizeInBytes];

            try
            {
                deviceContext = _deviceContextProvider.GetDeviceContext();
                HMACSHA256.HashData(DpapiDomainSeparator, deviceContext, derivedContext);

                return _keyStore.UnprotectData(encryptedBytes, derivedContext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(derivedContext);
                if (deviceContext is not null)
                {
                    CryptographicOperations.ZeroMemory(deviceContext);
                }
            }
        }
    }
}
