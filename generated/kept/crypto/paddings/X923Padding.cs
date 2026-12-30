using System;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Paddings
{
    partial class X923Padding
    {

        /// <summary>
        /// Add padding to a given block using Spans.
        /// </summary>
        /// <param name="block">The span to be padded.</param>
        /// <param name="position">The position where padding should start.</param>
        /// <returns>The number of bytes of padding added.</returns>
        public int AddPadding(Span<byte> block, int position)
        {
            int count = block.Length - position;
            if (count > 1)
            {
                var body = block[position..(block.Length - 1)];
                if (random == null)
                {
                    body.Fill(0x00);
                }
                else
                {
                    random.NextBytes(body);
                }
            }
            block[block.Length - 1] = (byte)count;
            return count;
        }

        /// <summary>
        /// Return the number of pad bytes found in the passed in block using Spans.
        /// </summary>
        /// <param name="block">The read-only span containing the padded data.</param>
        /// <returns>The number of pad bytes.</returns>
        /// <exception cref="InvalidCipherTextException">If the padding is corrupted.</exception>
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
