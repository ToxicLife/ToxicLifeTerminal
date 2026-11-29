using System.IO;
using System.Runtime.InteropServices;
using System.Windows;

namespace ToxicLifeTerminal.Services.Security
{
    public sealed partial class SecureClipboardService : IDisposable
    {
        private CancellationTokenSource? _clearCts;
        private readonly Lock _lock = new();

        public void CopySecretWithAutoClear(string secretText, TimeSpan? clearAfter = null)
        {
            if (string.IsNullOrEmpty(secretText))
            {
                return;
            }

            TimeSpan delay = clearAfter ?? TimeSpan.FromSeconds(20);

            var dataObject = new DataObject();
            dataObject.SetText(secretText, TextDataFormat.UnicodeText);

            dataObject.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(Array.Empty<byte>()));

            dataObject.SetData("CanIncludeInClipboardHistory", new MemoryStream([0, 0, 0, 0]));

            dataObject.SetData("CanUploadToCloudClipboard", new MemoryStream([0, 0, 0, 0]));

            Clipboard.SetDataObject(dataObject, copy: true);

            uint sequenceNumberAtCopy = GetClipboardSequenceNumber();

            ScheduleClear(sequenceNumberAtCopy, delay);
        }

        public void ClearImmediately()
        {
            lock (_lock)
            {
                _clearCts?.Cancel();
                _clearCts?.Dispose();
                _clearCts = null;
            }

            Application.Current?.Dispatcher.InvokeAsync(() =>
            {
                try
                {
                    Clipboard.Clear();
                }
                catch (COMException)
                { }
            });
        }

        private void ScheduleClear(uint expectedSequenceNumber, TimeSpan delay)
        {
            CancellationToken token;
            lock (_lock)
            {
                _clearCts?.Cancel();
                _clearCts?.Dispose();
                _clearCts = new CancellationTokenSource();
                token = _clearCts.Token;
            }

            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(delay, token);

                    if (GetClipboardSequenceNumber() == expectedSequenceNumber)
                    {
                        await Application.Current.Dispatcher.InvokeAsync(() =>
                        {
                            if (GetClipboardSequenceNumber() == expectedSequenceNumber)
                            {
                                try
                                {
                                    Clipboard.Clear();
                                }
                                catch (COMException) { }
                            }
                        });
                    }
                }
                catch (OperationCanceledException)
                { }
            }, token);
        }

        public void Dispose()
        {
            ClearImmediately();
        }

        [LibraryImport("user32.dll")]
        private static partial uint GetClipboardSequenceNumber();
    }
}
