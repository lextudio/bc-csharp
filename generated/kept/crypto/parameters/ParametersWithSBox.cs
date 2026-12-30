using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ParametersWithSBox
    {

        /// <summary>
        /// Copy the S-Box into a segment of a destination buffer.
        /// </summary>
        /// <param name="buf">The destination buffer.</param>
        /// <param name="off">The offset into the destination buffer.</param>
        /// <param name="len">The length to copy.</param>
        public void CopySBoxTo(byte[] buf, int off, int len) => Arrays.CopyBufferToSegment(sBox, buf, off, len);

        /// <summary>
        /// Allows internal access to the S-Box as a <see cref="ReadOnlySpan{T}"/>.
        /// </summary>
        internal ReadOnlySpan<byte> InternalSBox => sBox;

        /// <summary>
        /// Return the length of the S-Box in bytes.
        /// </summary>
        /// <returns>The length of the S-Box in bytes.</returns>
        public int SBoxLength => sBox.Length;
    }
}
