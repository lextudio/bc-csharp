using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class ThreefishEngine
    {

        /// <summary>
        /// Process a block of data represented as 64 bit words.
        /// </summary>
        /// <returns>the number of 8 byte words processed (which will be the same as the block size).</returns>
        /// <param name="inWords">a block sized buffer of words to process.</param>
        /// <param name="outWords">a block sized buffer of words to receive the output of the operation.</param>
        /// <exception cref="DataLengthException">if either the input or output is not block sized</exception>
        /// <exception cref="InvalidOperationException">if this engine is not initialised</exception>
        internal int ProcessBlock(ulong[] inWords, ulong[] outWords)
        {
            if (kw[blocksizeWords] == 0)
            {
                throw new InvalidOperationException("Threefish engine not initialised");
            }

            if (inWords.Length != blocksizeWords)
                throw new DataLengthException("input buffer too short");
            if (outWords.Length != blocksizeWords)
                throw new OutputLengthException("output buffer too short");

            if (forEncryption)
            {
                cipher.EncryptBlock(inWords, outWords);
            }
            else
            {
                cipher.DecryptBlock(inWords, outWords);
            }

            return blocksizeWords;
        }

        /**
         * Rotate left + xor part of the mix operation.
         */
        private static ulong RotlXor(ulong x, int n, ulong xor)
        {
            return ((x << n) | (x >> (64 - n))) ^ xor;
        }

        /**
         * Rotate xor + rotate right part of the unmix operation.
         */
        private static ulong XorRotr(ulong x, int n, ulong xor)
        {
            ulong xored = x ^ xor;
            return (xored >> n) | (xored << (64 - n));
        }

    }
}
