using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Sha256Digest
    {
        private const int DigestLength = 32;

        //private static uint Ch(uint x, uint y, uint z) => (x & y) ^ (z & ~x);
        private static uint Ch(uint x, uint y, uint z) => z ^ (x & (y ^ z));

        //private static uint Maj(uint x, uint y, uint z) => (x & y) ^ (x & z) ^ (y & z);
        private static uint Maj(uint x, uint y, uint z) => (x & y) | (z & (x ^ y));

        private static uint Sum0(uint x) => (x >> 2 | x << 30) ^ (x >> 13 | x << 19) ^ (x >> 22 | x << 10);

        private static uint Sum1(uint x) => (x >> 6 | x << 26) ^ (x >> 11 | x << 21) ^ (x >> 25 | x << 7);

        private static uint Theta0(uint x) => (x >> 7 | x << 25) ^ (x >> 18 | x << 14) ^ (x >> 3);

        private static uint Theta1(uint x) => (x >> 17 | x << 15) ^ (x >> 19 | x << 13) ^ (x >> 10);
    }
}
