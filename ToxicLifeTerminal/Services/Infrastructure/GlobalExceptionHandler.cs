using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;

namespace ToxicLifeTerminal.Infrastructure
{
    public sealed partial class GlobalExceptionHandler : IDisposable
    {
        private readonly Application _application;
        private readonly Action _cleanupAction;
        private bool _isRegistered;
        private volatile bool _isFatalShutdown;
        private uint _previousErrorMode;

        private const uint SEM_FAILCRITICALERRORS = 0x0001;
        private const uint SEM_NOGPFAULTERRORBOX = 0x0002;
        private const int ProcessExtensionPointDisablePolicy = 6;
        private const int ProcessImageLoadPolicy = 10;

        private const uint MB_OK = 0x00000000;
        private const uint MB_ICONERROR = 0x00000010;
        private const uint MB_SETFOREGROUND = 0x00010000;

        [LibraryImport("kernel32.dll")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial uint SetErrorMode(uint uMode);

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static unsafe partial bool SetProcessMitigationPolicy(
            int mitigationPolicy,
            void* lpBuffer,
            nuint dwLength);

        [LibraryImport("user32.dll", EntryPoint = "MessageBoxW", StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static partial int NativeMessageBox(nint hWnd, string text, string caption, uint type);

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY
        {
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_MITIGATION_IMAGE_LOAD_POLICY
        {
            public uint Flags;
        }

        public GlobalExceptionHandler(Application application, Action cleanupAction)
        {
            _application = application ?? throw new ArgumentNullException(nameof(application));
            _cleanupAction = cleanupAction ?? throw new ArgumentNullException(nameof(cleanupAction));
        }

        public void Register()
        {
            if (_isRegistered)
            {
                return;
            }

            ApplyProcessMitigations();

            uint currentMode = SetErrorMode(0);
            _previousErrorMode = SetErrorMode(currentMode | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);

            _application.DispatcherUnhandledException += OnDispatcherUnhandledException;
            AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

            _isRegistered = true;
        }

        private static unsafe void ApplyProcessMitigations()
        {
            var extPolicy = new PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY { Flags = 1 };
            SetProcessMitigationPolicy(
                ProcessExtensionPointDisablePolicy,
                &extPolicy,
                (nuint)sizeof(PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY));

            var imageLoadPolicy = new PROCESS_MITIGATION_IMAGE_LOAD_POLICY { Flags = 0x1 | 0x2 | 0x4 };
            SetProcessMitigationPolicy(
                ProcessImageLoadPolicy,
                &imageLoadPolicy,
                (nuint)sizeof(PROCESS_MITIGATION_IMAGE_LOAD_POLICY));
        }

        public void HandleFatalError(string message)
        {
            _isFatalShutdown = true;
            Cleanup();

            try
            {
                NativeMessageBox(0, message, "Critical Error", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
            }
            catch { }
            finally
            {
                ShutdownOrExit();
            }
        }

        private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            e.Handled = true;
            HandleFatalError("Unhandled UI exception.");
        }

        private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            _isFatalShutdown = true;
            Cleanup();
            Environment.FailFast(null);
        }

        private void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            e.SetObserved();
            _isFatalShutdown = true;
            Cleanup();
            Environment.FailFast(null);
        }

        private void Cleanup()
        {
            try
            {
                _cleanupAction.Invoke();
            }
            catch
            { }
        }

        private void ShutdownOrExit()
        {
            try
            {
                if (_application.Dispatcher.CheckAccess())
                {
                    _application.Shutdown(1);
                }
                else
                {
                    Environment.Exit(1);
                }
            }
            catch
            {
                Environment.Exit(1);
            }
        }

        public void Dispose()
        {
            if (!_isRegistered)
            {
                return;
            }

            _application.DispatcherUnhandledException -= OnDispatcherUnhandledException;
            AppDomain.CurrentDomain.UnhandledException -= OnDomainUnhandledException;
            TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;

            if (!_isFatalShutdown)
            {
                _ = SetErrorMode(_previousErrorMode);
            }

            _isRegistered = false;
        }
    }
}
