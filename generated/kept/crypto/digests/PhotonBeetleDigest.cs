using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class PhotonBeetleDigest
: IDigest
    {
        private const int INITIAL_RATE_INBYTES = 16;
        private const int RATE_INBYTES = 4;
        private const int STATE_INBYTES = 32;
        private const int TAG_INBYTES = 32;
        private const int LAST_THREE_BITS_OFFSET = 5;
        private const int ROUND = 12;
        private const int Dq = 3;
        private const int Dr = 7;
        private const int DSquare = 64;
        private const int S = 4;
        private const int S_1 = 3;

        private static readonly byte[] RC = { //[ROUND][D] flattened
             1,  0,  2,  6, 14, 15, 13,  9,
             3,  2,  0,  4, 12, 13, 15, 11,
             7,  6,  4,  0,  8,  9, 11, 15,
            14, 15, 13,  9,  1,  0,  2,  6,
            13, 12, 14, 10,  2,  3,  1,  5,
            11, 10,  8, 12,  4,  5,  7,  3,
             6,  7,  5,  1,  9,  8, 10, 14,
            12, 13, 15, 11,  3,  2,  0,  4,
             9,  8, 10, 14,  6,  7,  5,  1,
             2,  3,  1,  5, 13, 12, 14, 10,
             5,  4,  6,  2, 10, 11,  9, 13,
            10, 11,  9, 13,  5,  4,  6,  2,
        };

        private static readonly byte[][] MixColMatrix = { //[D][D]
            new byte[]{  2,  4,  2, 11,  2,  8,  5,  6 },
            new byte[]{ 12,  9,  8, 13,  7,  7,  5,  2 },
            new byte[]{  4,  4, 13, 13,  9,  4, 13,  9 },
            new byte[]{  1,  6,  5,  1, 12, 13, 15, 14 },
            new byte[]{ 15, 12,  9, 13, 14,  5, 14, 13 },
            new byte[]{  9, 14,  5, 15,  4, 12,  9,  6 },
            new byte[]{ 12,  2,  2, 10,  3,  1,  1, 14 },
            new byte[]{ 15,  1, 13, 10,  5, 10,  2,  3 }
        };

        private static readonly byte[] sbox = { 12, 5, 6, 11, 9, 0, 10, 13, 3, 14, 15, 8, 4, 7, 1, 2 };
    }
}
