using System;
using System.Diagnostics;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Bcpg
{
    partial class BcpgInputStream
    {
        internal const int MinPartialBufferSize = 512; // RFC 9580 sec. 4.2.1.4: first partial length >= 512 octets

        internal static BcpgInputStream Wrap(Stream inStr)
        {
            if (inStr is BcpgInputStream bcpg)
                return bcpg;

            return new BcpgInputStream(inStr);
        }

        /// <summary>Read until the buffer is full.</summary>
        /// <param name="buffer">The buffer to fill.</param>
        /// <exception cref="EndOfStreamException">The stream ended before the buffer was filled.</exception>
        public void ReadFully(Span<byte> buffer) => StreamUtilities.RequireBytes(this, buffer);

        /// <summary>Read a byte, which must be available.</summary>
        /// <returns>The byte read.</returns>
        /// <exception cref="EndOfStreamException">The end of the stream was reached.</exception>
        public byte RequireByte() => StreamUtilities.RequireByte(this);
    }
}
