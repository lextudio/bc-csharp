using System;

using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Crypto.Modes
{
    partial class KCtrBlockCipher
: IStreamCipher, IBlockCipherMode
    {

        /**
        * return the underlying block cipher that we are wrapping.
        *
        * @return the underlying block cipher that we are wrapping.
        */
        public IBlockCipher UnderlyingCipher => engine;

        /// <inheritdoc/>
        public bool IsPartialBlockOkay
        {
            get { return true; }
        }

        /// <inheritdoc/>
        public int ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output)
        {
            int blockSize = GetBlockSize();
            Check.DataLength(input, blockSize, "input buffer too short");
            Check.OutputLength(output, blockSize, "output buffer too short");

            ProcessBytes(input[..blockSize], output);

            return blockSize;
        }
    }
}
