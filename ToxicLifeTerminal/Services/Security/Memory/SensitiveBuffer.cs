using System.Buffers;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace ToxicLifeTerminal.Services.Security.Memory
{
    public sealed unsafe partial class SensitiveBuffer : MemoryManager<byte>
    {
        private const nuint PageSize = 4096;
        private const uint MEM_COMMIT = 0x1000;
        private const uint MEM_RESERVE = 0x2000;
        private const uint MEM_RELEASE = 0x8000;
        private const uint PAGE_READWRITE = 0x04;

        private readonly NativeMemoryHandle? _handle;
        private readonly int _length;
        private int _disposed;

        public bool IsMemoryLocked => _handle?.IsMemoryLocked ?? false;

        public int Length
        {
            get
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _length;
            }
        }

        public ReadOnlySpan<byte> Span => DangerousGetWritableSpan();

        public new ReadOnlyMemory<byte> Memory
        {
            get
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _length == 0 ? ReadOnlyMemory<byte>.Empty : CreateMemory(_length);
            }
        }

        private SensitiveBuffer(NativeMemoryHandle? handle, int length)
        {
            _handle = handle;
            _length = length;
        }

        public static SensitiveBuffer Allocate(int byteCount)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(byteCount);

            if (byteCount == 0)
            {
                return new SensitiveBuffer(null, 0);
            }

            nuint requested = (nuint)byteCount;
            nuint alignedSize = (requested + PageSize - 1) & ~(PageSize - 1);

            nint ptr = 0;
            bool locked = false;

            try
            {
                ptr = VirtualAlloc(0, alignedSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                if (ptr == 0)
                {
                    throw new OutOfMemoryException("Failed to allocate protected virtual memory.");
                }

                locked = VirtualLock(ptr, alignedSize);
                var handle = new NativeMemoryHandle(ptr, alignedSize, locked);

                ptr = 0;
                locked = false;

                return new SensitiveBuffer(handle, byteCount);
            }
            catch
            {
                if (locked && ptr != 0)
                {
                    VirtualUnlock(ptr, alignedSize);
                }

                if (ptr != 0)
                {
                    VirtualFree(ptr, 0, MEM_RELEASE);
                }

                throw;
            }
        }

        public static SensitiveBuffer FromSpan(Span<byte> source, bool clearSource = true)
        {
            SensitiveBuffer? instance = null;
            try
            {
                if (source.IsEmpty)
                {
                    return new SensitiveBuffer(null, 0);
                }

                instance = Allocate(source.Length);
                source.CopyTo(instance.DangerousGetWritableSpan());

                var result = instance;
                instance = null;
                return result;
            }
            finally
            {
                instance?.Dispose(true);

                if (clearSource && !source.IsEmpty)
                {
                    CryptographicOperations.ZeroMemory(source);
                }
            }
        }

        public static SensitiveBuffer FromReadOnlySpan(ReadOnlySpan<byte> source)
        {
            if (source.IsEmpty)
            {
                return new SensitiveBuffer(null, 0);
            }

            SensitiveBuffer? instance = null;
            try
            {
                instance = Allocate(source.Length);
                source.CopyTo(instance.DangerousGetWritableSpan());

                var result = instance;
                instance = null;
                return result;
            }
            finally
            {
                instance?.Dispose(true);
            }
        }

        public static SensitiveBuffer FromSecureString(SecureString secureString)
        {
            ArgumentNullException.ThrowIfNull(secureString);

            if (secureString.Length == 0)
            {
                return new SensitiveBuffer(null, 0);
            }

            nint bstrPtr = 0;
            SensitiveBuffer? instance = null;
            try
            {
                bstrPtr = Marshal.SecureStringToBSTR(secureString);
                int charCount = secureString.Length;
                var chars = new ReadOnlySpan<char>((void*)bstrPtr, charCount);

                int byteCount = Encoding.UTF8.GetByteCount(chars);
                instance = Allocate(byteCount);

                Encoding.UTF8.GetBytes(chars, instance.DangerousGetWritableSpan());

                var result = instance;
                instance = null;
                return result;
            }
            finally
            {
                instance?.Dispose(true);

                if (bstrPtr != 0)
                {
                    Marshal.ZeroFreeBSTR(bstrPtr);
                }
            }
        }

        public Span<byte> DangerousGetWritableSpan()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (_handle == null || _length == 0)
            {
                return Span<byte>.Empty;
            }

            if (_handle.IsInvalid || _handle.IsClosed)
            {
                throw new ObjectDisposedException(nameof(SensitiveBuffer));
            }

            nint ptr = _handle.DangerousGetHandle();
            var span = new Span<byte>((void*)ptr, _length);

            GC.KeepAlive(this);
            return span;
        }

        public override Span<byte> GetSpan() => DangerousGetWritableSpan();

        public Memory<byte> DangerousGetWritableMemory()
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            return _length == 0 ? Memory<byte>.Empty : CreateMemory(_length);
        }

        public override MemoryHandle Pin(int elementIndex = 0)
        {
            if ((uint)elementIndex > (uint)_length)
            {
                throw new ArgumentOutOfRangeException(nameof(elementIndex));
            }

            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (_handle == null || _length == 0)
            {
                return new MemoryHandle(null, pinnable: this);
            }

            bool success = false;

            try
            {
                _handle.DangerousAddRef(ref success);
                void* pinnedPtr = (byte*)_handle.DangerousGetHandle() + elementIndex;
                return new MemoryHandle(pinnedPtr, pinnable: this);
            }
            catch
            {
                if (success)
                {
                    _handle.DangerousRelease();
                }
                throw;
            }
        }

        public override void Unpin()
        {
            if (_handle != null && _length > 0)
            {
                _handle.DangerousRelease();
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _handle?.Dispose();
            }
        }

        private sealed class NativeMemoryHandle : SafeHandle
        {
            private readonly nuint _allocatedBytes;
            private int _isMemoryLocked;

            public bool IsMemoryLocked => Volatile.Read(ref _isMemoryLocked) != 0;

            public NativeMemoryHandle(nint ptr, nuint allocatedBytes, bool isMemoryLocked)
                : base(invalidHandleValue: 0, ownsHandle: true)
            {
                SetHandle(ptr);
                _allocatedBytes = allocatedBytes;
                _isMemoryLocked = isMemoryLocked ? 1 : 0;
            }

            public override bool IsInvalid => handle == 0;

            protected override bool ReleaseHandle()
            {
                if (handle != 0)
                {
                    NativeMemory.Clear((void*)handle, _allocatedBytes);

                    if (Interlocked.Exchange(ref _isMemoryLocked, 0) != 0)
                    {
                        VirtualUnlock(handle, _allocatedBytes);
                    }

                    VirtualFree(handle, 0, MEM_RELEASE);
                    SetHandle(0);
                }
                return true;
            }
        }

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial nint VirtualAlloc(nint lpAddress, nuint dwSize, uint flAllocationType, uint flProtect);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool VirtualFree(nint lpAddress, nuint dwSize, uint dwFreeType);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool VirtualLock(nint lpAddress, nuint dwSize);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool VirtualUnlock(nint lpAddress, nuint dwSize);
    }
}
