using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class IsaacEngine
    {
        // Constants
        private static readonly int SizeL = 8;
        private static readonly int StateArraySize = SizeL << 5; // 256

        private static void Mix(uint[] x)
        {
            uint x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3], x4 = x[4], x5 = x[5], x6 = x[6], x7 = x[7];
            x0 ^= x1 << 11; x3 += x0; x1 += x2;
            x1 ^= x2 >>  2; x4 += x1; x2 += x3;
            x2 ^= x3 <<  8; x5 += x2; x3 += x4;
            x3 ^= x4 >> 16; x6 += x3; x4 += x5;
            x4 ^= x5 << 10; x7 += x4; x5 += x6;
            x5 ^= x6 >>  4; x0 += x5; x6 += x7;
            x6 ^= x7 <<  8; x1 += x6; x7 += x0;
            x7 ^= x0 >>  9; x2 += x7; x0 += x1;
            x[0] = x0; x[1] = x1; x[2] = x2; x[3] = x3; x[4] = x4; x[5] = x5; x[6] = x6; x[7] = x7;
        }
    }
}
