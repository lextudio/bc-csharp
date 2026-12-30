using System;

using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Paddings
{
    partial class Pkcs7Padding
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
            byte padValue = (byte)count;
            block[position..].Fill(padValue);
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
            byte padValue = block[block.Length - 1];
            int count = padValue;
            int position = block.Length - count;

            int failed = (position | (count - 1)) >> 31;
            for (int i = 0; i < block.Length; ++i)
            {
                failed |= (block[i] ^ padValue) & ~((i - position) >> 31);
            }
            if (failed != 0)
                throw new InvalidCipherTextException("pad block corrupted");

            return count;
        }
    }
}
