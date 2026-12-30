using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class GOfbBlockCipher
: IBlockCipherMode
    {

        /**
        * return the underlying block cipher that we are wrapping.
        *
        * @return the underlying block cipher that we are wrapping.
        */
        public IBlockCipher UnderlyingCipher => cipher;

        /// <inheritdoc/>
        public bool IsPartialBlockOkay
        {
            get { return true; }
        }

        /// <inheritdoc/>
        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            Check.DataLength(input, blockSize, "input buffer too short");
            Check.OutputLength(output, blockSize, "output buffer too short");

            if (firstStep)
            {
                firstStep = false;
                cipher.ProcessBlock(ofbV, ofbOutV);
                N3 = (int)Pack.LE_To_UInt32(ofbOutV, 0);
                N4 = (int)Pack.LE_To_UInt32(ofbOutV, 4);
            }
            N3 += C2;
            N4 += C1;
            if (N4 < C1)  // addition is mod (2**32 - 1)
            {
                if (N4 > 0)
                {
                    N4++;
                }
            }
            Pack.UInt32_To_LE((uint)N3, ofbV, 0);
            Pack.UInt32_To_LE((uint)N4, ofbV, 4);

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
