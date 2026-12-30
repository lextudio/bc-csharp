using System;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Tls.Crypto.Impl.BC
{
    partial class BcChaCha20Poly1305
    {
        private static readonly byte[] Zeroes = new byte[15];

        /// <inheritdoc/>
        public void Reset()
        {
        }

        /// <inheritdoc/>
        public void SetKey(ReadOnlySpan<byte> key)
        {
            KeyParameter cipherKey = new KeyParameter(key);
            cipher.Init(isEncrypting, new ParametersWithIV(cipherKey, Zeroes.AsSpan(0, 12)));
        }
    }
}
