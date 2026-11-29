using System.Buffers;

namespace ToxicLifeTerminal.Services.Security.Memory
{
    public sealed class SensitiveBufferWriter : IBufferWriter<byte>
    {
        private readonly SensitiveBuffer _buffer;
        private int _writtenCount;

        public int WrittenCount => _writtenCount;

        public SensitiveBufferWriter(SensitiveBuffer buffer)
        {
            _buffer = buffer ?? throw new ArgumentNullException(nameof(buffer));
        }

        public void Advance(int count)
        {
            if (count < 0 || count > _buffer.Length - _writtenCount)
            {
                throw new InvalidOperationException("Attempted to advance past the end of SensitiveBuffer.");
            }

            _writtenCount += count;
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);

            int remaining = _buffer.Length - _writtenCount;
            int required = sizeHint == 0 ? 1 : sizeHint;

            if (required > remaining)
            {
                throw new InvalidOperationException("Insufficient capacity in SensitiveBufferWriter.");
            }

            return _buffer.DangerousGetWritableMemory().Slice(_writtenCount);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);

            int remaining = _buffer.Length - _writtenCount;
            int required = sizeHint == 0 ? 1 : sizeHint;

            if (required > remaining)
            {
                throw new InvalidOperationException("Insufficient capacity in SensitiveBufferWriter.");
            }

            return _buffer.DangerousGetWritableSpan().Slice(_writtenCount);
        }
    }
}
