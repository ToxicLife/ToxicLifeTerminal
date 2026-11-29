using Microsoft.Win32;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Security
{
    public sealed class DeviceContextProvider : IDeviceContextProvider
    {
        public byte[] GetDeviceContext()
        {
            ReadOnlySpan<byte> domainTag = [0x54, 0x4C, 0x54, 0x5F, 0x43, 0x54, 0x58, 0x5F, 0x56, 0x31];
            ReadOnlySpan<byte> separator = [0x00];

            string? machineGuid = GetMachineGuid();
            string? userSid = GetCurrentUserSid();

            if (string.IsNullOrWhiteSpace(machineGuid) || string.IsNullOrWhiteSpace(userSid))
            {
                throw new CryptographicException("Unable to acquire trusted device context identifiers.");
            }

            using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            hasher.AppendData(domainTag);

            AppendUtf8OnStack(hasher, machineGuid);
            hasher.AppendData(separator);
            AppendUtf8OnStack(hasher, userSid);

            byte[] pinnedHash = GC.AllocateArray<byte>(SHA256.HashSizeInBytes, pinned: true);
            if (!hasher.TryGetHashAndReset(pinnedHash, out _))
            {
                CryptographicOperations.ZeroMemory(pinnedHash);
                throw new CryptographicException("Failed to compute device context hash.");
            }

            return pinnedHash;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void AppendUtf8OnStack(IncrementalHash hasher, string value)
        {
            int maxByteCount = Encoding.UTF8.GetMaxByteCount(value.Length);
            Span<byte> buffer = maxByteCount <= 512
                ? stackalloc byte[maxByteCount]
                : new byte[maxByteCount];

            try
            {
                int written = Encoding.UTF8.GetBytes(value, buffer);
                hasher.AppendData(buffer[..written]);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }
        }

        private static string? GetCurrentUserSid()
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                return identity.User?.Value;
            }
            catch
            {
                return null;
            }
        }

        private static string? GetMachineGuid()
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var cryptoKey = baseKey.OpenSubKey(@"Software\Microsoft\Cryptography");
                return cryptoKey?.GetValue("MachineGuid") as string;
            }
            catch
            {
                return null;
            }
        }
    }
}
