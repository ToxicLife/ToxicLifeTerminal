using System.Runtime.InteropServices;
using System.Windows;
using Microsoft.Extensions.DependencyInjection;
using ToxicLifeTerminal.Infrastructure;
using ToxicLifeTerminal.Services.Infrastructure;
using ToxicLifeTerminal.Services.Security;
using ToxicLifeTerminal.ViewModels;
using ToxicLifeTerminal.Views;

namespace ToxicLifeTerminal
{
    public partial class App : Application
    {
        private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800;

        [LibraryImport("kernel32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool SetDefaultDllDirectories(uint directoryFlags);
        private SingleStartService? _singleStartService;
        private ServiceProvider? _serviceProvider;
        private GlobalExceptionHandler? _exceptionHandler;
        private int _isCleanedUp;

        protected override async void OnStartup(StartupEventArgs e)
        {
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

            _exceptionHandler = new GlobalExceptionHandler(this, Cleanup);
            _exceptionHandler.Register();

            var deviceContextProvider = new DeviceContextProvider();
            _singleStartService = new SingleStartService(deviceContextProvider);

            if (!_singleStartService.IsSingleInstance())
            {
                Shutdown(0);
                return;
            }

            base.OnStartup(e);

            try
            {
                var services = new ServiceCollection();
                DependencyInjection.ConfigureServices(services, deviceContextProvider);
                _serviceProvider = services.BuildServiceProvider(new ServiceProviderOptions
                {
                    ValidateScopes = true,
                    ValidateOnBuild = true
                });

                var mainViewModel = _serviceProvider.GetRequiredService<MainViewModel>();
                var mainWindow = new MainWindow { DataContext = mainViewModel };
                mainWindow.Show();

                await mainViewModel.InitializeAsync();
            }
            catch
            {
                _exceptionHandler.HandleFatalError("Application failed to initialize.");
            }
        }

        private void Cleanup()
        {
            if (Interlocked.Exchange(ref _isCleanedUp, 1) != 0)
                return;

            try
            {
                _serviceProvider?.Dispose();
                _serviceProvider = null;

                _singleStartService?.Dispose();
                _singleStartService = null;

                _exceptionHandler?.Dispose();
                _exceptionHandler = null;
            }
            catch { }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            Cleanup();
            base.OnExit(e);
        }
    }
}