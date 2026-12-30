using System;
using System.Runtime.CompilerServices;

using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class SparkleDigest
: IDigest
    {

        private const int RATE_BYTES = 16;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint ELL(uint x)
        {
            return Integers.RotateRight(x, 16) ^ (x & 0xFFFFU);
        }
    }
}
