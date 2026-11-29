namespace ToxicLifeTerminal.Services.Security.Interfaces
{
    public interface ITokenKeyStore
    {
        public byte[] ProtectData(ReadOnlySpan<byte> clearData, ReadOnlySpan<byte> optionalEntropy);
        public byte[] UnprotectData(ReadOnlySpan<byte> encryptedData, ReadOnlySpan<byte> optionalEntropy);
    }
}
