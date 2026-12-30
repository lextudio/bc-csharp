using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Prng.Drbg
{
    partial class HashSP800Drbg
    {

        private static readonly IDictionary<string, int> SeedLens =
            new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        // this will always add the shorter length byte array mathematically to the
        // longer length byte array.
        // be careful....
        private void AddTo(Span<byte> longer, ReadOnlySpan<byte> shorter)
        {
            int off = longer.Length - shorter.Length;

            uint carry = 0;
            int i = shorter.Length;
            while (--i >= 0)
            {
                carry += (uint)longer[off + i] + shorter[i];
                longer[off + i] = (byte)carry;
                carry >>= 8;
            }

            i = off;
            while (--i >= 0)
            {
                carry += longer[i];
                longer[i] = (byte)carry;
                carry >>= 8;
            }
        }
    }
}
