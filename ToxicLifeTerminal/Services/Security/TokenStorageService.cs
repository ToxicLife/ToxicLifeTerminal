using System.IO;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Security
{
    [SupportedOSPlatform("windows")]
    public sealed class TokenStorageService : ITokenStorageService
    {
        private const int MaxTokenFileSize = 64 * 1024;
        private readonly IDataEncryptionService _encryptionService;
        private readonly string _appDataDir;
        private readonly string _tokenFilePath;
        private readonly SemaphoreSlim _fileLock = new(1, 1);
        private readonly CancellationTokenSource _disposeCts = new();
        private int _disposed;

        public TokenStorageService(IDataEncryptionService encryptionService)
        {
            _encryptionService = encryptionService ?? throw new ArgumentNullException(nameof(encryptionService));

            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                throw new InvalidOperationException("LocalApplicationData path is unavailable.");
            }

            _appDataDir = Path.Combine(localAppData, "ToxicLifeTerminal");
            EnsureSecureDirectory(_appDataDir);
            _tokenFilePath = Path.Combine(_appDataDir, "session.dat");
        }

        public bool HasToken()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            try
            {
                var fileInfo = new FileInfo(_tokenFilePath);
                return fileInfo.Exists
                       && !fileInfo.Attributes.HasFlag(FileAttributes.ReparsePoint)
                       && fileInfo.Length is > 0 and <= MaxTokenFileSize;
            }
            catch
            {
                return false;
            }
        }

        public async Task SaveTokenAsync(ReadOnlyMemory<byte> tokenBytes, CancellationToken ct = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (tokenBytes.IsEmpty)
            {
                await DeleteTokenAsync(ct).ConfigureAwait(false);
                return;
            }

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
            await _fileLock.WaitAsync(linkedCts.Token).ConfigureAwait(false);

            byte[]? encryptedBytes = null;
            string tempFile = Path.Combine(_appDataDir, $"{Guid.NewGuid():N}.tmp");

            try
            {
                EnsureNotReparsePoint(_appDataDir, isDirectory: true);
                if (File.Exists(_tokenFilePath))
                {
                    EnsureNotReparsePoint(_tokenFilePath, isDirectory: false);
                }

                encryptedBytes = _encryptionService.EncryptBytes(tokenBytes.Span);

                await using (var fs = new FileStream(
                    tempFile,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: 4096,
                    options: FileOptions.Asynchronous | FileOptions.WriteThrough))
                {
                    await fs.WriteAsync(encryptedBytes, linkedCts.Token).ConfigureAwait(false);
                    await fs.FlushAsync(linkedCts.Token).ConfigureAwait(false);
                }

                File.SetAttributes(tempFile, FileAttributes.Hidden | FileAttributes.NotContentIndexed);
                ResetFileAttributesQuietly(_tokenFilePath);
                File.Move(tempFile, _tokenFilePath, overwrite: true);
            }
            finally
            {
                if (encryptedBytes is not null)
                {
                    CryptographicOperations.ZeroMemory(encryptedBytes);
                }

                TryDeleteFileQuietly(tempFile);
                ReleaseLockSafely();
            }
        }

        public async Task<T> UseDecryptedTokenAsync<T>(
            TokenSpanFunc<T> action,
            T fallbackValue,
            CancellationToken ct = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            ArgumentNullException.ThrowIfNull(action);

            if (!HasToken())
                return fallbackValue;

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
            await _fileLock.WaitAsync(linkedCts.Token).ConfigureAwait(false);

            byte[]? encryptedBytes = null;
            byte[]? decryptedBytes = null;
            bool shouldDeleteCorrupted = false;

            try
            {
                if (!File.Exists(_tokenFilePath))
                    return fallbackValue;

                EnsureNotReparsePoint(_tokenFilePath, isDirectory: false);

                await using (var fs = new FileStream(
                    _tokenFilePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.None,
                    bufferSize: 4096,
                    options: FileOptions.Asynchronous | FileOptions.SequentialScan))
                {
                    if (fs.Length is <= 0 or > MaxTokenFileSize)
                    {
                        shouldDeleteCorrupted = true;
                        return fallbackValue;
                    }

                    encryptedBytes = new byte[(int)fs.Length];
                    await fs.ReadExactlyAsync(encryptedBytes, linkedCts.Token).ConfigureAwait(false);
                }

                decryptedBytes = _encryptionService.DecryptBytes(encryptedBytes);
                if (decryptedBytes.Length == 0)
                    return fallbackValue;

                return action(decryptedBytes);
            }
            catch (CryptographicException)
            {
                shouldDeleteCorrupted = true;
                return fallbackValue;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                return fallbackValue;
            }
            finally
            {
                if (decryptedBytes is not null)
                    CryptographicOperations.ZeroMemory(decryptedBytes);
                if (encryptedBytes is not null)
                    CryptographicOperations.ZeroMemory(encryptedBytes);

                if (shouldDeleteCorrupted)
                    await WipeAndDeleteInternalAsync().ConfigureAwait(false);

                ReleaseLockSafely();
            }
        }

        public async Task DeleteTokenAsync(CancellationToken ct = default)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _disposeCts.Token);
            await _fileLock.WaitAsync(linkedCts.Token).ConfigureAwait(false);

            try
            {
                await WipeAndDeleteInternalAsync().ConfigureAwait(false);
            }
            finally
            {
                ReleaseLockSafely();
            }
        }

        private async Task WipeAndDeleteInternalAsync()
        {
            try
            {
                if (!File.Exists(_tokenFilePath))
                    return;

                var attrs = File.GetAttributes(_tokenFilePath);
                if (attrs.HasFlag(FileAttributes.ReparsePoint))
                {
                    File.Delete(_tokenFilePath);
                    return;
                }

                ResetFileAttributesQuietly(_tokenFilePath);

                var fileInfo = new FileInfo(_tokenFilePath);
                long length = fileInfo.Length;

                if (length is > 0 and <= MaxTokenFileSize)
                {
                    byte[] wipeChunk = new byte[Math.Min((int)length, 4096)];
                    try
                    {
                        await using var fs = new FileStream(
                            _tokenFilePath,
                            FileMode.Open,
                            FileAccess.Write,
                            FileShare.None,
                            bufferSize: 4096,
                            options: FileOptions.Asynchronous | FileOptions.WriteThrough);

                        long remaining = length;
                        while (remaining > 0)
                        {
                            int toWrite = (int)Math.Min(remaining, wipeChunk.Length);
                            RandomNumberGenerator.Fill(wipeChunk.AsSpan(0, toWrite));
                            await fs.WriteAsync(wipeChunk.AsMemory(0, toWrite)).ConfigureAwait(false);
                            remaining -= toWrite;
                        }

                        await fs.FlushAsync().ConfigureAwait(false);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(wipeChunk);
                    }
                }

                File.Delete(_tokenFilePath);
            }
            catch
            {
                TryDeleteFileQuietly(_tokenFilePath);
            }
        }

        private static void EnsureSecureDirectory(string path)
        {
            if (File.Exists(path) || Directory.Exists(path))
            {
                var existingAttrs = File.GetAttributes(path);
                if (existingAttrs.HasFlag(FileAttributes.ReparsePoint) || !existingAttrs.HasFlag(FileAttributes.Directory))
                {
                    if (existingAttrs.HasFlag(FileAttributes.Directory))
                        Directory.Delete(path, recursive: false);
                    else
                        File.Delete(path);
                }
            }

            using var identity = WindowsIdentity.GetCurrent();
            var currentUser = identity.User
                ?? throw new UnauthorizedAccessException("Unable to resolve current user SID.");

            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            security.AddAccessRule(new FileSystemAccessRule(
                currentUser,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
            var dirInfo = FileSystemAclExtensions.CreateDirectory(security, path);
            dirInfo.Refresh();
            if (dirInfo.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                Directory.Delete(path, recursive: false);
                throw new UnauthorizedAccessException("Untrusted directory reparse point detected.");
            }
            dirInfo.SetAccessControl(security);
            dirInfo.Attributes |= FileAttributes.NotContentIndexed;
        }
        private static void EnsureNotReparsePoint(string path, bool isDirectory)
        {
            var attrs = File.GetAttributes(path);
            if (attrs.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new UnauthorizedAccessException("Reparse point detected at target path.");
            }
            if (isDirectory != attrs.HasFlag(FileAttributes.Directory))
            {
                throw new UnauthorizedAccessException("Unexpected file system entry type.");
            }
        }
        private static void ResetFileAttributesQuietly(string filePath)
        {
            try
            {
                if (File.Exists(filePath))
                {
                    File.SetAttributes(filePath, FileAttributes.Normal);
                }
            }
            catch { }
        }
        private static void TryDeleteFileQuietly(string filePath)
        {
            try
            {
                if (File.Exists(filePath))
                {
                    var attrs = File.GetAttributes(filePath);
                    if (!attrs.HasFlag(FileAttributes.ReparsePoint))
                    {
                        File.SetAttributes(filePath, FileAttributes.Normal);
                    }
                    File.Delete(filePath);
                }
            }
            catch { }
        }
        private void ReleaseLockSafely()
        {
            try
            {
                _fileLock.Release();
            }
            catch (ObjectDisposedException) { }
        }
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            try
            {
                _disposeCts.Cancel();
            }
            catch { }
        }
    }
}
