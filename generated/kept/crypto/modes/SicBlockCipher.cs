using System;

using Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class SicBlockCipher
: IBlockCipherMode
    {

        /// <summary>
        /// The underlying block cipher that we are wrapping.
        /// </summary>
        /// <returns>The underlying block cipher that we are wrapping.</returns>
        public IBlockCipher UnderlyingCipher => cipher;

        /// <summary>
        /// Indicates whether partial blocks are okay for this mode.
        /// </summary>
        public virtual bool IsPartialBlockOkay
        {
            get { return true; }
        }

        /// <summary>
        /// Process a block of data using Spans.
        /// </summary>
        /// <param name="input">The input span.</param>
        /// <param name="output">The output span.</param>
        /// <returns>The number of bytes processed.</returns>
        public virtual int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            cipher.ProcessBlock(counter, 0, counterOut, 0);

            //
            // XOR the counterOut with the plaintext producing the cipher text
            //
            for (int i = 0; i < counterOut.Length; i++)
            {
                output[i] = (byte)(counterOut[i] ^ input[i]);
            }

            // Increment the counter
            int j = counter.Length;
            while (--j >= 0 && ++counter[j] == 0)
            {
            }

            return counter.Length;
        }
    }
}
