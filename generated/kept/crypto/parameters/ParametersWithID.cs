using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ParametersWithID
    {

        /// <summary>
        /// Copy the ID into a segment of a destination buffer.
        /// </summary>
        /// <param name="buf">The destination buffer.</param>
        /// <param name="off">The offset into the destination buffer.</param>
        /// <param name="len">The length to copy.</param>
        public void CopyIDTo(byte[] buf, int off, int len) => Arrays.CopyBufferToSegment(id, buf, off, len);

        /// <summary>
        /// Return the length of the ID in bytes.
        /// </summary>
        /// <returns>The length of the ID in bytes.</returns>
        public int IDLength => id.Length;

        /// <summary>
        /// Allows internal access to the ID as a <see cref="ReadOnlySpan{T}"/>.
        /// </summary>
        internal ReadOnlySpan<byte> InternalID => id;
    }
}
