using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Security
{
    [SupportedOSPlatform("windows")]
    public sealed unsafe partial class TokenKeyStore : ITokenKeyStore
    {
        private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;

        [StructLayout(LayoutKind.Sequential)]
        private struct DATA_BLOB
        {
            public uint cbData;
            public byte* pbData;
        }

        [LibraryImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CryptProtectData(
            DATA_BLOB* pDataIn,
            nint szDataDescr,
            DATA_BLOB* pOptionalEntropy,
            nint pvReserved,
            nint pPromptStruct,
            uint dwFlags,
            DATA_BLOB* pDataOut);

        [LibraryImport("crypt32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool CryptUnprotectData(
            DATA_BLOB* pDataIn,
            nint ppszDataDescr,
            DATA_BLOB* pOptionalEntropy,
            nint pvReserved,
            nint pPromptStruct,
            uint dwFlags,
            DATA_BLOB* pDataOut);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint LocalFree(nint hMem);

        public byte[] ProtectData(ReadOnlySpan<byte> clearData, ReadOnlySpan<byte> optionalEntropy)
        {
            if (clearData.IsEmpty)
                throw new ArgumentException("Clear data cannot be empty.", nameof(clearData));

            DATA_BLOB dataOut = default;

            fixed (byte* pClear = clearData)
            fixed (byte* pEntropy = optionalEntropy)
            {
                DATA_BLOB dataIn = new()
                {
                    cbData = (uint)clearData.Length,
                    pbData = pClear
                };

                DATA_BLOB entropyBlob = new()
                {
                    cbData = (uint)optionalEntropy.Length,
                    pbData = pEntropy
                };

                DATA_BLOB* pEntropyBlob = optionalEntropy.IsEmpty ? null : &entropyBlob;

                if (!CryptProtectData(&dataIn, 0, pEntropyBlob, 0, 0, CRYPTPROTECT_UI_FORBIDDEN, &dataOut))
                {
                    throw new CryptographicException(Marshal.GetLastWin32Error());
                }
            }

            try
            {
                var result = new byte[dataOut.cbData];
                new ReadOnlySpan<byte>(dataOut.pbData, (int)dataOut.cbData).CopyTo(result);
                return result;
            }
            finally
            {
                if (dataOut.pbData != null)
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>(dataOut.pbData, (int)dataOut.cbData));
                    LocalFree((nint)dataOut.pbData);
                }
            }
        }

        public byte[] UnprotectData(ReadOnlySpan<byte> encryptedData, ReadOnlySpan<byte> optionalEntropy)
        {
            if (encryptedData.IsEmpty)
                throw new ArgumentException("Encrypted data cannot be empty.", nameof(encryptedData));

            DATA_BLOB dataOut = default;

            fixed (byte* pEncrypted = encryptedData)
            fixed (byte* pEntropy = optionalEntropy)
            {
                DATA_BLOB dataIn = new()
                {
                    cbData = (uint)encryptedData.Length,
                    pbData = pEncrypted
                };

                DATA_BLOB entropyBlob = new()
                {
                    cbData = (uint)optionalEntropy.Length,
                    pbData = pEntropy
                };

                DATA_BLOB* pEntropyBlob = optionalEntropy.IsEmpty ? null : &entropyBlob;

                if (!CryptUnprotectData(&dataIn, 0, pEntropyBlob, 0, 0, CRYPTPROTECT_UI_FORBIDDEN, &dataOut))
                {
                    throw new CryptographicException(Marshal.GetLastWin32Error());
                }
            }

            try
            {
                byte[] pinnedResult = GC.AllocateArray<byte>((int)dataOut.cbData, pinned: true);
                new ReadOnlySpan<byte>(dataOut.pbData, (int)dataOut.cbData).CopyTo(pinnedResult);
                return pinnedResult;
            }
            finally
            {
                if (dataOut.pbData != null)
                {
                    CryptographicOperations.ZeroMemory(new Span<byte>(dataOut.pbData, (int)dataOut.cbData));
                    LocalFree((nint)dataOut.pbData);
                }
            }
        }
    }
}
