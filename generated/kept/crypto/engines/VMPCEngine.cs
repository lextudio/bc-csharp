using System;

using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class VmpcEngine
    {

        /// <inheritdoc/>
        public virtual void ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output)
        {
            Check.OutputLength(output, input.Length, "output buffer too short");

            for (int i = 0; i < input.Length; i++)
            {
                byte pn = P[n];
                s = P[(s + pn) & 0xFF];
                byte ps = P[s];
                output[i] = (byte)(input[i] ^ P[(P[ps] + 1) & 0xFF]);
                P[n] = ps;
                P[s] = pn;
                n = (byte)(n + 1);
            }
        }

        internal static void KsaRound(byte[] P, ref byte S, ReadOnlySpan<byte> input)
        {
            byte s = S;
            int modulus = input.Length, offset = 0;
            for (int m = 0; m < 768; m++)
            {
                byte pm = P[m & 0xFF];
                s = P[(s + pm + input[offset]) & 0xFF];
                int t = offset + 1 - modulus;
                offset = t + (modulus & (t >> 31));
                P[m & 0xFF] = P[s];
                P[s] = pm;
            }
            S = s;
        }
    }
}
