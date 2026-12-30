using System;
using System.Runtime.CompilerServices;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class SeedEngine
    {
        private const int BlockSize = 16;

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (wKey == null)
                throw new InvalidOperationException("SEED engine not initialised");

            Check.DataLength(input, BlockSize, "input buffer too short");
            Check.OutputLength(output, BlockSize, "output buffer too short");

            long l = (long)Pack.BE_To_UInt64(input);
            long r = (long)Pack.BE_To_UInt64(input[8..]);

            if (forEncryption)
            {
                for (int i = 0; i < 32; i += 4)
                {
                    int w0 = wKey[i + 0];
                    int w1 = wKey[i + 1];
                    int w2 = wKey[i + 2];
                    int w3 = wKey[i + 3];

                    l ^= F(w0, w1, r);
                    r ^= F(w2, w3, l);
                }
            }
            else
            {
                for (int i = 28; i >= 0; i -= 4)
                {
                    int w0 = wKey[i + 0];
                    int w1 = wKey[i + 1];
                    int w2 = wKey[i + 2];
                    int w3 = wKey[i + 3];

                    l ^= F(w2, w3, r);
                    r ^= F(w0, w1, l);
                }
            }

            Pack.UInt64_To_BE((ulong)r, output);
            Pack.UInt64_To_BE((ulong)l, output[8..]);

            return BlockSize;
        }
    }
}
