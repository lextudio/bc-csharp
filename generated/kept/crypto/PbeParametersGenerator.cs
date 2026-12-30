using System;
using System.Text;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto
{
    partial class PbeParametersGenerator
    {

        /// <summary>Initialise the generator with the password, salt and iteration count.</summary>
        /// <param name="password">The password, as bytes.</param>
        /// <param name="salt">The salt.</param>
        /// <param name="iterationCount">The number of iterations the derivation function is to be applied for.</param>
        public virtual void Init(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int iterationCount)
        {
            this.mPassword = password.ToArray();
            this.mSalt = salt.ToArray();
            this.mIterationCount = iterationCount;
        }

        /// <summary>
        /// Convert a password to bytes according to the PKCS#5 scheme (one byte per character, no padding).
        /// </summary>
        /// <param name="password">The password.</param>
        /// <returns>The password as bytes.</returns>
        public static byte[] Pkcs5PasswordToBytes(ReadOnlySpan<char> password) => Strings.ToByteArray(password);

        /// <summary>Convert a password to bytes according to the PKCS#5 scheme using UTF-8.</summary>
        /// <param name="password">The password.</param>
        /// <returns>The password as UTF-8 bytes.</returns>
        public static byte[] Pkcs5PasswordToUtf8Bytes(ReadOnlySpan<char> password) => Strings.ToUtf8ByteArray(password);

        /// <summary>
        /// Convert a password to bytes according to the PKCS#12 scheme (big-endian Unicode with two zero bytes of
        /// padding at the end).
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="wrongPkcs12Zero">
        /// true to produce two zero bytes for an empty password, as some historical implementations did.
        /// </param>
        /// <returns>The password as bytes.</returns>
        public static byte[] Pkcs12PasswordToBytes(char[] password, bool wrongPkcs12Zero)
        {
            if (password == null || password.Length < 1)
                return wrongPkcs12Zero ? new byte[2] : Array.Empty<byte>();

            // 2 pad bytes.
            byte[] bytes = new byte[Encoding.BigEndianUnicode.GetByteCount(password) + 2];
            Encoding.BigEndianUnicode.GetBytes(password, 0, password.Length, bytes, 0);
            return bytes;
        }

        /// <summary>
        /// Convert a password to bytes according to the PKCS#12 scheme (big-endian Unicode with two zero bytes of
        /// padding at the end).
        /// </summary>
        /// <param name="password">The password.</param>
        /// <returns>The password as bytes.</returns>
        public static byte[] Pkcs12PasswordToBytes(ReadOnlySpan<char> password) =>
            Pkcs12PasswordToBytes(password, wrongPkcs12Zero: false);

        /// <summary>
        /// Convert a password to bytes according to the PKCS#12 scheme (big-endian Unicode with two zero bytes of
        /// padding at the end).
        /// </summary>
        /// <param name="password">The password.</param>
        /// <param name="wrongPkcs12Zero">
        /// true to produce two zero bytes for an empty password, as some historical implementations did.
        /// </param>
        /// <returns>The password as bytes.</returns>
        public static byte[] Pkcs12PasswordToBytes(ReadOnlySpan<char> password, bool wrongPkcs12Zero)
        {
            if (password.IsEmpty)
                return wrongPkcs12Zero ? new byte[2] : Array.Empty<byte>();

            // 2 pad bytes.
            byte[] bytes = new byte[Encoding.BigEndianUnicode.GetByteCount(password) + 2];
            Encoding.BigEndianUnicode.GetBytes(password, bytes);
            return bytes;
        }
    }
}
