namespace ToxicLifeTerminal.Services.Security.Interfaces
{
    public interface IDataEncryptionService
    {
        public byte[] EncryptBytes(ReadOnlySpan<byte> plainBytes);
        public byte[] DecryptBytes(ReadOnlySpan<byte> encryptedBytes);
    }
}
