using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ToxicLifeTerminal.Services.Security.Memory;
using ToxicLifeTerminal.ViewModels;

namespace ToxicLifeTerminal.Views
{
    public partial class TwoFaLoginView : UserControl
    {
        public TwoFaLoginView()
        {
            InitializeComponent();

            CommandManager.AddPreviewExecutedHandler(TotpBox, OnRestrictedCommandPreviewExecuted);
            Unloaded += OnUnloaded;
        }

        private void OnRestrictedCommandPreviewExecuted(object sender, ExecutedRoutedEventArgs e)
        {
            if (e.Command == ApplicationCommands.Copy || e.Command == ApplicationCommands.Cut)
            {
                e.Handled = true;
            }
        }

        private async void OnVerifyButtonClick(object sender, RoutedEventArgs e)
        {
            if (DataContext is not TwoFaLoginViewModel vm)
            {
                return;
            }

            using SensitiveBuffer totpBuffer = ExtractAndClearTotp(TotpBox);
            await vm.VerifyTotpAsync(totpBuffer);
        }

        private static SensitiveBuffer ExtractAndClearTotp(TextBox textBox)
        {
            string text = textBox.Text;
            textBox.Clear();

            if (string.IsNullOrWhiteSpace(text))
            {
                return SensitiveBuffer.Allocate(0);
            }

            int byteCount = Encoding.UTF8.GetByteCount(text);
            var buffer = SensitiveBuffer.Allocate(byteCount);
            Encoding.UTF8.GetBytes(text, buffer.DangerousGetWritableSpan());
            return buffer;
        }

        private void OnUnloaded(object sender, RoutedEventArgs e)
        {
            Unloaded -= OnUnloaded;
            TotpBox.Clear();
        }
    }
}
