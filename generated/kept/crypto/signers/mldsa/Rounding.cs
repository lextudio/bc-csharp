using System;

namespace Org.BouncyCastle.Crypto.Signers.MLDsa
{
    partial class Rounding
    {

        internal static void DecomposeAll(int[] c0, int[] c1, int gamma2)
        {
            const int n = MLDsaEngine.N, q = MLDsaEngine.Q;

            if (gamma2 == (q - 1) / 32)
            {
                for (int i = 0; i < n; ++i)
                {
                    int a = c1[i];
                    int a1 = (a + 127) >> 7;
                    a1 = (a1 * 1025 + (1 << 21)) >> 22;
                    a1 &= 15;
                    int a0 = a - a1 * 2 * gamma2;
                    a0 -= (((q - 1) / 2 - a0) >> 31) & q;
                    c0[i] = a0;
                    c1[i] = a1;
                }
            }
            else if (gamma2 == (q - 1) / 88)
            {
                for (int i = 0; i < n; ++i)
                {
                    int a = c1[i];
                    int a1 = (a + 127) >> 7;
                    a1 = (a1 * 11275 + (1 << 23)) >> 24;
                    a1 ^= ((43 - a1) >> 31) & a1;
                    int a0 = a - a1 * 2 * gamma2;
                    a0 -= (((q - 1) / 2 - a0) >> 31) & q;
                    c0[i] = a0;
                    c1[i] = a1;
                }
            }
            else
            {
                throw new ArgumentException("Wrong Gamma2!");
            }
        }
    }
}
