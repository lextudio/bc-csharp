using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ParametersWithSalt
    {

        /// <summary>
        /// Copy the salt into a segment of a destination buffer.
        /// </summary>
        /// <param name="buf">The destination buffer.</param>
        /// <param name="off">The offset into the destination buffer.</param>
        /// <param name="len">The length to copy.</param>
        public void CopySaltTo(byte[] buf, int off, int len) => Arrays.CopyBufferToSegment(salt, buf, off, len);

        /// <summary>
        /// Allows internal access to the salt as a <see cref="ReadOnlySpan{T}"/>.
        /// </summary>
        internal ReadOnlySpan<byte> InternalSalt => salt;

        /// <summary>
        /// Return the length of the salt in bytes.
        /// </summary>
        /// <returns>The length of the salt in bytes.</returns>
        public int SaltLength => salt.Length;
    }
}
