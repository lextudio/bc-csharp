using System;

using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Paddings
{
    partial class TbcPadding
    {

        /// <inheritdoc/>
        public virtual int AddPadding(Span<byte> block, int position)
        {
            byte lastByte = position > 0 ? block[position - 1] : block[block.Length - 1];
            byte padValue = (byte)((lastByte & 1) - 1);

            var padding = block[position..];
            padding.Fill(padValue);
            return padding.Length;
        }

        /// <inheritdoc/>
        public virtual int PadCount(ReadOnlySpan<byte> block)
        {
            int i = block.Length;
            int code = block[--i], count = 1, countingMask = -1;
            while (--i >= 0)
            {
                int next = block[i];
                int matchMask = ((next ^ code) - 1) >> 31;
                countingMask &= matchMask;
                count -= countingMask;
            }
            return count;
        }
    }
}
