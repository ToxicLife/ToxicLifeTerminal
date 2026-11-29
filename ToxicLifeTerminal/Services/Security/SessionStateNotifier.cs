using System;
using System.Collections.Generic;
using System.Text;
using ToxicLifeTerminal.Services.Security.Interfaces;

namespace ToxicLifeTerminal.Services.Security
{
    public sealed class SessionStateNotifier : ISessionStateNotifier
    {
        private int _isExpiredNotified;

        public event EventHandler? SessionExpired;

        public void NotifySessionExpired()
        {
            if (Interlocked.Exchange(ref _isExpiredNotified, 1) == 0)
            {
                SessionExpired?.Invoke(this, EventArgs.Empty);
            }
        }

        public void ResetSessionState()
        {
            Volatile.Write(ref _isExpiredNotified, 0);
        }
    }
}
