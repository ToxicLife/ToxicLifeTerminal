using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Interop;

namespace ToxicLifeTerminal.Views
{
    public partial class MainWindow : Window
    {
        private const uint WDA_EXCLUDEFROMCAPTURE = 0x00000011;

        [LibraryImport("user32.dll", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool SetWindowDisplayAffinity(nint hWnd, uint dwAffinity);

        public MainWindow()
        {
            InitializeComponent();
            SourceInitialized += OnSourceInitialized;
            Closed += OnWindowClosed;
        }

        private void OnSourceInitialized(object? sender, EventArgs e)
        {
            SourceInitialized -= OnSourceInitialized;

            nint handle = new WindowInteropHelper(this).Handle;
            if (handle == 0 || !SetWindowDisplayAffinity(handle, WDA_EXCLUDEFROMCAPTURE))
            {
                TriggerEmergencyShutdown();
            }
        }

        protected override AutomationPeer OnCreateAutomationPeer() => new EmptyWindowAutomationPeer(this);

        private sealed class EmptyWindowAutomationPeer(Window owner) : WindowAutomationPeer(owner)
        {
            protected override List<AutomationPeer> GetChildrenCore() => [];
            protected override string GetNameCore() => string.Empty;
            protected override string GetAutomationIdCore() => string.Empty;
            public override object? GetPattern(PatternInterface patternInterface) => null;
        }

        private void OnWindowClosed(object? sender, EventArgs e)
        {
            Closed -= OnWindowClosed;
            DataContext = null;

            GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
            GC.WaitForPendingFinalizers();
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void TriggerEmergencyShutdown() => Environment.FailFast(null);
    }
}