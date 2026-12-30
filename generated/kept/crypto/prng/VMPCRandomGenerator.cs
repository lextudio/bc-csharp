using System;

using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Crypto.Prng
{
    partial class VmpcRandomGenerator
    {

        /// <inheritdoc/>
        public void AddSeedMaterial(ReadOnlySpan<byte> seed)
        {
            lock (P)
            {
                for (int m = 0; m < seed.Length; m++)
                {
                    byte pn = P[n];
                    s = P[(s + pn + seed[m]) & 0xff];
                    P[n] = P[s];
                    P[s] = pn;
                    n = (byte)(n + 1);
                }
            }
        }

        /// <inheritdoc/>
        public void NextBytes(Span<byte> bytes)
        {
            lock (P)
            {
                for (int i = 0; i < bytes.Length; ++i)
                {
                    byte pn = P[n];
                    s = P[(s + pn) & 0xFF];
                    byte ps = P[s];
                    bytes[i] = P[(P[ps] + 1) & 0xFF];
                    P[s] = pn;
                    P[n] = ps;
                    n = (byte)(n + 1);
                }
            }
        }
    }
}
