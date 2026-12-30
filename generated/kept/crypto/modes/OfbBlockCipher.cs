using System;

using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class OfbBlockCipher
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
        public bool IsPartialBlockOkay
        {
            get { return true; }
        }

        /// <summary>
        /// Process a block of data using Spans.
        /// </summary>
        /// <param name="input">The input span.</param>
        /// <param name="output">The output span.</param>
        /// <returns>The number of bytes processed.</returns>
        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            Check.DataLength(input, blockSize, "input buffer too short");
            Check.OutputLength(output, blockSize, "output buffer too short");

            cipher.ProcessBlock(ofbV, ofbOutV);

            //
            // XOR the ofbV with the plaintext producing the cipher text (and
            // the next input block).
            //
            for (int i = 0; i < blockSize; i++)
            {
                output[i] = (byte)(ofbOutV[i] ^ input[i]);
            }

            //
            // change over the input block.
            //
            Array.Copy(ofbV, blockSize, ofbV, 0, ofbV.Length - blockSize);
            Array.Copy(ofbOutV, 0, ofbV, ofbV.Length - blockSize, blockSize);

            return blockSize;
        }
    }
}
