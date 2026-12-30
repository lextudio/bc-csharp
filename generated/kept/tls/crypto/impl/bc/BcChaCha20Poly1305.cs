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

        private void InitMac()
        {
            Span<byte> firstBlock = stackalloc byte[64];
            cipher.ProcessBytes(firstBlock, firstBlock);
            mac.Init(firstBlock[..32]);
            firstBlock.Fill(0x00);
        }

        private void UpdateMac(byte[] buf, int off, int len)
        {
            mac.BlockUpdate(buf, off, len);

            int partial = len % 16;
            if (partial != 0)
            {
                mac.BlockUpdate(Zeroes, 0, 16 - partial);
            }
        }
    }
}
