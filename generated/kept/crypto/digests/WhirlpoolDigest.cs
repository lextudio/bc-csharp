using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class WhirlpoolDigest
: IDigest
    {

        private static ulong PackIntoUInt64(int b7, int b6, int b5, int b4, int b3, int b2, int b1, int b0)
        {
            return ((ulong)b7 << 56) ^
                   ((ulong)b6 << 48) ^
                   ((ulong)b5 << 40) ^
                   ((ulong)b4 << 32) ^
                   ((ulong)b3 << 24) ^
                   ((ulong)b2 << 16) ^
                   ((ulong)b1 << 8) ^
                    (ulong)b0;
        }

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            for (int i = 0; i < input.Length; ++i)
            {
                Update(input[i]);
            }
        }
    }
}
