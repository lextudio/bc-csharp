using System;

using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Paddings
{
    partial class ISO10126d2Padding
    {

        /// <inheritdoc/>
        public int AddPadding(Span<byte> block, int position)
        {
            int count = block.Length - position;
            if (count > 1)
            {
                random.NextBytes(block[position..(block.Length - 1)]);
            }
            block[block.Length - 1] = (byte)count;

            return count;
        }

        /// <inheritdoc/>
        public int PadCount(ReadOnlySpan<byte> block)
        {
            int count = block[block.Length - 1];
            int position = block.Length - count;

            int failed = (position | (count - 1)) >> 31;
            if (failed != 0)
                throw new InvalidCipherTextException("pad block corrupted");

            return count;
        }
    }
}
