using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class LongDigest
: IDigest
    {
        private const int MyByteLength = 128;

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            int inOff = 0;
            int length = input.Length;

            //
            // fill the current word
            //
            while ((xBufOff != 0) && (length > 0))
            {
                Update(input[inOff]);

                inOff++;
                length--;
            }

            //
            // process whole words.
            //
            while (length >= xBuf.Length)
            {
                ProcessWord(input.Slice(inOff, xBuf.Length));

                inOff += xBuf.Length;
                length -= xBuf.Length;
                byteCount1 += xBuf.Length;
            }

            //
            // load in the remainder.
            //
            while (length > 0)
            {
                Update(input[inOff]);

                inOff++;
                length--;
            }
        }

        //private static ulong Ch(ulong x, ulong y, ulong z) => (x & y) ^ (z & ~x);
        private static ulong Ch(ulong x, ulong y, ulong z) => z ^ (x & (y ^ z));

        //private static ulong Maj(ulong x, ulong y, ulong z) => (x & y) ^ (x & z) ^ (y & z);
        private static ulong Maj(ulong x, ulong y, ulong z) => (x & y) | (z & (x ^ y));

        private static ulong Sum0(ulong x) => (x << 36 | x >> 28) ^ (x << 30 | x >> 34) ^ (x << 25 | x >> 39);

        private static ulong Sum1(ulong x) => (x << 50 | x >> 14) ^ (x << 46 | x >> 18) ^ (x << 23 | x >> 41);

        private static ulong Sigma0(ulong x) => (x << 63 | x >> 1) ^ (x << 56 | x >> 8) ^ (x >> 7);

        private static ulong Sigma1(ulong x) => (x << 45 | x >> 19) ^ (x << 3 | x >> 61) ^ (x >> 6);
    }
}
