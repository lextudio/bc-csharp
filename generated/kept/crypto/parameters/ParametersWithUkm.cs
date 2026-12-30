using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ParametersWithUkm
    {

        /// <summary>
        /// Copy the UKM into a segment of a destination buffer.
        /// </summary>
        /// <param name="buf">The destination buffer.</param>
        /// <param name="off">The offset into the destination buffer.</param>
        /// <param name="len">The length to copy.</param>
        public void CopyUkmTo(byte[] buf, int off, int len) => Arrays.CopyBufferToSegment(ukm, buf, off, len);

        /// <summary>
        /// Return the length of the UKM in bytes.
        /// </summary>
        /// <returns>The length of the UKM in bytes.</returns>
        public int UkmLength => ukm.Length;
    }
}
