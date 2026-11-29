using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using ToxicLifeTerminal.Services.Security;
using ToxicLifeTerminal.Services.Security.Memory;
using ToxicLifeTerminal.ViewModels;

namespace ToxicLifeTerminal.Views
{
    public partial class RegisterView : UserControl
    {
        public RegisterView()
        {
            InitializeComponent();

            CommandManager.AddPreviewExecutedHandler(EmailBox, OnRestrictedCommandPreviewExecuted);
            CommandManager.AddPreviewExecutedHandler(PwdBox, OnRestrictedCommandPreviewExecuted);
            CommandManager.AddPreviewExecutedHandler(ConfirmPwdBox, OnRestrictedCommandPreviewExecuted);

            Unloaded += OnUnloaded;
        }

        private void OnRestrictedCommandPreviewExecuted(object sender, ExecutedRoutedEventArgs e)
        {
            if (e.Command == ApplicationCommands.Copy || e.Command == ApplicationCommands.Cut)
            {
                e.Handled = true;
            }
        }

        private async void OnNextClick(object sender, RoutedEventArgs e)
        {
            if (DataContext is not RegisterViewModel vm)
            {
                return;
            }

            using SensitiveBuffer emailBuffer = ExtractEmailUtf8(EmailBox);
            using SensitiveBuffer pwdBuffer = PwdBox.ExtractAndClear();
            using SensitiveBuffer confirmBuffer = ConfirmPwdBox.ExtractAndClear();

            bool succeeded = await vm.SubmitRegistrationAsync(emailBuffer, pwdBuffer, confirmBuffer);
            if (succeeded)
            {
                EmailBox.Clear();
            }
        }

        private static SensitiveBuffer ExtractEmailUtf8(TextBox textBox)
        {
            string text = textBox.Text;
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
            ClearSensitiveInputs();
        }

        public void ClearSensitiveInputs()
        {
            PwdBox.Clear();
            ConfirmPwdBox.Clear();
            EmailBox.Clear();
        }
    }
}
