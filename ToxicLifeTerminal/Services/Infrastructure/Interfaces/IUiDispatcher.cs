using System;
using System.Collections.Generic;
using System.Text;

namespace ToxicLifeTerminal.Services.Infrastructure.Interfaces
{
    public interface IUiDispatcher
    {
        bool CheckAccess();
        Task InvokeAsync(Action action, CancellationToken cancellationToken = default);
        void Invoke(Action action);
    }
}
