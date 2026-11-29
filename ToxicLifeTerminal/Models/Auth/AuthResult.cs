namespace ToxicLifeTerminal.Models.Auth
{
    public sealed record AuthResult(AuthFlowStatus Status, string? ErrorMessage = null);
}
