using System.Security;
using System.Security.Cryptography;
using System.Windows.Controls;
using ToxicLifeTerminal.Services.Security.Memory;

namespace ToxicLifeTerminal.Services.Security
{
    public static class PasswordBoxSecurityExtensions
    {
        private const int MaxPasswordChars = 512;

        public static SensitiveBuffer ExtractAndClear(this PasswordBox passwordBox)
        {
            ArgumentNullException.ThrowIfNull(passwordBox);

            SecureString? securePwd = null;
            try
            {
                securePwd = passwordBox.SecurePassword;
                passwordBox.Clear();

                int length = securePwd.Length;
                if (length == 0)
                {
                    return SensitiveBuffer.Allocate(0);
                }

                if (length > MaxPasswordChars)
                {
                    throw new CryptographicException("Password length exceeds maximum allowed security limit.");
                }

                return SensitiveBuffer.FromSecureString(securePwd);
            }
            finally
            {
                securePwd?.Dispose();
            }
        }
    }
}
