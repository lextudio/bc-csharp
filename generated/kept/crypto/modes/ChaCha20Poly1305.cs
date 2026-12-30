using System;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class ChaCha20Poly1305
    {

        private const int BufSize = 64;
        private const int KeySize = 32;
        private const int MacSize = 16;
        private static readonly byte[] Zeros = new byte[MacSize - 1];

        private const ulong AadLimit = ulong.MaxValue;
        private const ulong DataLimit = ((1UL << 32) - 1) * 64;

        private ulong IncrementCount(ulong count, uint increment, ulong limit)
        {
            if (count > (limit - increment))
                throw new InvalidOperationException ("Limit exceeded");

            return count + increment;
        }

        private void InitMac()
        {
            Span<byte> firstBlock = stackalloc byte[64];
            try
            {
                chacha20.ProcessBytes(firstBlock, firstBlock);

                // Avoids a KeyParameter, with its heap copy of the one-time key, for every message. The type test is
                // exact because Poly1305 is not sealed: a subclass must still see Init(ICipherParameters).
                if (poly1305.GetType() == typeof(Poly1305))
                {
                    ((Poly1305)poly1305).Init(firstBlock[..32]);
                }
                else
                {
                    poly1305.Init(new KeyParameter(firstBlock[..32]));
                }
            }
            finally
            {
                Arrays.ZeroMemory(firstBlock);
            }
        }

        private void PadMac(ulong count)
        {
            int partial = (int)count & (MacSize - 1);
            if (0 != partial)
            {
                poly1305.BlockUpdate(Zeros, 0, MacSize - partial);
            }
        }
    }
}
