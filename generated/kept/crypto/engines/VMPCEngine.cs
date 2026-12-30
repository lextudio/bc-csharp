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
    }
}
