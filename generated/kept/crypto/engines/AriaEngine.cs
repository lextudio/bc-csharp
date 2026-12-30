using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class AriaEngine
    {

        /// <inheritdoc/>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            if (roundKeys == null)
                throw new InvalidOperationException("ARIA engine not initialised");

            Check.DataLength(input, BlockSize, "input buffer too short");
            Check.OutputLength(output, BlockSize, "output buffer too short");

            byte[] z = new byte[BlockSize];
            input[..BlockSize].CopyTo(z);

            int i = 0, rounds = roundKeys.Length - 3;
            while (i < rounds)
            {
                FO(z, roundKeys[i++]);
                FE(z, roundKeys[i++]);
            }

            FO(z, roundKeys[i++]);
            Xor(z, roundKeys[i++]);
            SL2(z);
            Xor(z, roundKeys[i]);

            z.CopyTo(output);

            return BlockSize;
        }

        /// <summary>Compute one round of the key schedule.</summary>
        /// <param name="w">The working value for this round.</param>
        /// <param name="wr">The working value to rotate and mix in.</param>
        /// <param name="n">The rotation, in bits.</param>
        /// <returns>The result of the round.</returns>
        protected static byte[] KeyScheduleRound(byte[] w, byte[] wr, int n)
        {
            byte[] rk = new byte[16];

            int off = n >> 3, right = n & 7, left = 8 - right;

            int hi = wr[15 - off];
            for (int to = 0; to < 16; ++to)
            {
                int lo = wr[(to - off) & 0xF];
                int b = (hi << left | lo >> right) ^ w[to];
                rk[to] = (byte)b;
                hi = lo;
            }

            return rk;
        }
    }
}
