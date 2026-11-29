using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Security
{
    [SupportedOSPlatform("windows")]
    public sealed class SingleStartService : IDisposable
    {
        private Mutex? _appMutex;
        private bool _hasHandle;
        private int _disposed;
        private readonly IDeviceContextProvider _deviceContextProvider;

        public SingleStartService(IDeviceContextProvider deviceContextProvider)
        {
            _deviceContextProvider = deviceContextProvider ?? throw new ArgumentNullException(nameof(deviceContextProvider));
        }

        public bool IsSingleInstance()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (_hasHandle)
                return true;

            byte[]? deviceContext = null;
            Mutex? createdMutex = null;

            try
            {
                deviceContext = _deviceContextProvider.GetDeviceContext();
                string mutexName = GenerateMutexName(deviceContext);

                var security = CreateRestrictedMutexSecurity();

                createdMutex = MutexAcl.Create(
                    initiallyOwned: false,
                    name: mutexName,
                    createdNew: out _,
                    mutexSecurity: security);

                try
                {
                    _hasHandle = createdMutex.WaitOne(0, exitContext: false);
                }
                catch (AbandonedMutexException)
                {
                    _hasHandle = true;
                }

                if (_hasHandle)
                {
                    _appMutex = createdMutex;
                    createdMutex = null;
                }

                return _hasHandle;
            }
            catch
            {
                return false;
            }
            finally
            {
                createdMutex?.Dispose();

                if (deviceContext is not null)
                {
                    CryptographicOperations.ZeroMemory(deviceContext);
                }
            }
        }

        private static MutexSecurity CreateRestrictedMutexSecurity()
        {
            using var identity = WindowsIdentity.GetCurrent();
            var currentUser = identity.User
                ?? throw new UnauthorizedAccessException("Unable to resolve current user SID.");

            var security = new MutexSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            security.AddAccessRule(new MutexAccessRule(
                currentUser,
                MutexRights.FullControl,
                AccessControlType.Allow));

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.AddAccessRule(new MutexAccessRule(
                systemSid,
                MutexRights.FullControl,
                AccessControlType.Allow));

            return security;
        }

        private static string GenerateMutexName(ReadOnlySpan<byte> deviceContext)
        {
            ReadOnlySpan<byte> domainTag = "SingleInstanceMutex_v1"u8;
            Span<byte> hashResult = stackalloc byte[HMACSHA256.HashSizeInBytes];

            try
            {
                HMACSHA256.HashData(domainTag, deviceContext, hashResult);
                var dynamicGuid = new Guid(hashResult[..16]);
                return $@"Local\ToxicLifeTerminal_{dynamicGuid:N}";
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hashResult);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            if (_appMutex is null)
                return;

            try
            {
                if (_hasHandle)
                {
                    _appMutex.ReleaseMutex();
                }
            }
            catch (ApplicationException)
            { }
            finally
            {
                _hasHandle = false;
                _appMutex.Dispose();
                _appMutex = null;
            }
        }
    }
}
