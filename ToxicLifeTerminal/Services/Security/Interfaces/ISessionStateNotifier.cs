namespace ToxicLifeTerminal.Services.Security.Interfaces
{
    public interface ISessionStateNotifier
    {
        event EventHandler? SessionExpired;
        void NotifySessionExpired();
        void ResetSessionState();
    }
}
