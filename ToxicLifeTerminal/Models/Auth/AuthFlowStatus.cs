namespace ToxicLifeTerminal.Models.Auth
{
    public enum AuthFlowStatus
    {
        Success,
        InvalidCredentials,
        TwoFactorRequired,
        ValidationError,
        RateLimited,
        NetworkError,
        ServerError
    }
}
