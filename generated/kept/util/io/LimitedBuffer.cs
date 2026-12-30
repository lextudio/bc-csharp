using System;

namespace Org.BouncyCastle.Utilities.IO
{
    partial class LimitedBuffer
    {

        /// <summary>Copy the buffered bytes to a destination.</summary>
        /// <param name="buffer">The destination.</param>
        /// <returns>The number of bytes copied.</returns>
        public int CopyTo(Span<byte> buffer)
        {
            buf.AsSpan(0, count).CopyTo(buffer);
            return count;
        }

        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            buffer.CopyTo(buf.AsSpan(count));
            count += buffer.Length;
        }
    }
}
