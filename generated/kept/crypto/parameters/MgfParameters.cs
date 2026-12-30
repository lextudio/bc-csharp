using System;
using System.Buffers;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class MgfParameters
    {

        /// <summary>Copy the seed to a buffer.</summary>
        /// <param name="buf">The buffer to copy to.</param>
        /// <param name="off">The offset into <paramref name="buf"/> at which to start writing.</param>
        /// <param name="len">The number of bytes expected, which must equal the seed length.</param>
        public void CopySeedTo(byte[] buf, int off, int len) => Arrays.CopyBufferToSegment(seed, buf, off, len);

        /// <summary>Return the seed.</summary>
        /// <param name="buffer">The buffer.</param>
        /// <param name="offset">The offset into the array.</param>
        [Obsolete("Use 'CopySeedTo' instead")]
        public void GetSeed(byte[] buffer, int offset) => seed.CopyTo(buffer, offset);

        /// <summary>Return the seed.</summary>
        /// <param name="output">The buffer to write the output to.</param>
        public void GetSeed(Span<byte> output)
        {
            seed.CopyTo(output);
        }

        internal ReadOnlySpan<byte> InternalSeed => seed;

        /// <summary>Gets the seed length.</summary>
        public int SeedLength => seed.Length;
    }
}
