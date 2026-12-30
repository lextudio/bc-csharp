using System;
using System.Diagnostics;

using System.Runtime.CompilerServices;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Blake2bDigest
: IDigest
    {
        /*
         * BLAKE2b Initialization Vector (the same as SHA-512 IV).
         *
         * Produced from the square root of primes 2, 3, 5, 7, 11, 13, 17, 19.
         */
        private static readonly ulong[] IV =
        {
            0x6a09e667f3bcc908UL, 0xbb67ae8584caa73bUL, 0x3c6ef372fe94f82bUL, 0xa54ff53a5f1d36f1UL,
            0x510e527fade682d1UL, 0x9b05688c2b3e6c1fUL, 0x1f83d9abfb41bd6bUL, 0x5be0cd19137e2179UL
        };

        // Message word permutations
        private static readonly byte[] Sigma =
        {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
            11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4,
            7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8,
            9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13,
            2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9,
            12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11,
            13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10,
            6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5,
            10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0,
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3,
        };

        /// <inheritdoc />
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            if (input.IsEmpty)
                return;

            int remainingLength = 0; // left bytes of buffer

            if (bufferPos != 0)
            {
                // commenced, incomplete buffer

                // complete the buffer:
                remainingLength = BLOCK_LENGTH_BYTES - bufferPos;
                if (remainingLength >= input.Length)
                {
                    input.CopyTo(buffer.AsSpan(bufferPos));
                    bufferPos += input.Length;
                    return;
                }

                // full buffer + at least 1 byte
                input[..remainingLength].CopyTo(buffer.AsSpan(bufferPos));
                IncrementCounter(BLOCK_LENGTH_BYTES);
                Compress(buffer);
                bufferPos = 0;
                Array.Clear(buffer, 0, buffer.Length);// clear buffer
            }

            // process blocks except last block (also if last block is full)
            int blockWiseLastPos = input.Length - BLOCK_LENGTH_BYTES;
            int messagePos = remainingLength;
            while (messagePos < blockWiseLastPos)
            {
                // block wise 128 bytes without buffer:
                IncrementCounter(BLOCK_LENGTH_BYTES);
                Compress(input[messagePos..]);
                messagePos += BLOCK_LENGTH_BYTES;
            }

            // fill the buffer with left bytes, this might be a full block
            input[messagePos..].CopyTo(buffer.AsSpan());
            bufferPos += input.Length - messagePos;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void G(ulong m1, ulong m2, ref ulong a, ref ulong b, ref ulong c, ref ulong d)
        {
            a += b + m1;
            d = Longs.RotateRight(d ^ a, 32);
            c += d;
            b = Longs.RotateRight(b ^ c, 24);

            a += b + m2;
            d = Longs.RotateRight(d ^ a, 16);
            c += d;
            b = Longs.RotateRight(b ^ c, 63);
        }
    }
}
