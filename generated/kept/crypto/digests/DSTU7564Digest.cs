using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Dstu7564Digest
: IDigest
    {

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            while (bufOff != 0 && input.Length > 0)
            {
                Update(input[0]);
                input = input[1..];
            }

            while (input.Length >= blockSize)
            {
                ProcessBlock(input);
                input = input[blockSize..];
                ++inputBlocks;
            }

            while (input.Length > 0)
            {
                Update(input[0]);
                input = input[1..];
            }
        }
    }
}
