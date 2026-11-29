using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ToxicLifeTerminal.Services.Security.Memory;
using ToxicLifeTerminal.ViewModels;

namespace ToxicLifeTerminal.Views
{
    public partial class TwoFaRegisterView : UserControl
    {
        public TwoFaRegisterView()
        {
            InitializeComponent();

            CommandManager.AddPreviewExecutedHandler(TotpBox, OnRestrictedCommandPreviewExecuted);
            CommandManager.AddPreviewExecutedHandler(ManualKeyBox, OnRestrictedCommandPreviewExecuted);

            Unloaded += OnUnloaded;
        }

        private void OnRestrictedCommandPreviewExecuted(object sender, ExecutedRoutedEventArgs e)
        {
            if (e.Command == ApplicationCommands.Copy || e.Command == ApplicationCommands.Cut)
            {
                e.Handled = true;
            }
        }

        private async void OnConfirmButtonClick(object sender, RoutedEventArgs e)
        {
            if (DataContext is not TwoFaRegisterViewModel vm)
            {
                return;
            }

            using SensitiveBuffer totpBuffer = ExtractAndClearTotp(TotpBox);
            await vm.Confirm2FaAsync(totpBuffer);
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
            ManualKeyBox.Clear();
        }
    }
}
