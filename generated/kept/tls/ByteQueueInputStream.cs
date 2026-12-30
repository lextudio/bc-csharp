using System;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Tls
{
    partial class ByteQueueInputStream
    {

        /// <inheritdoc/>
        public override int Read(Span<byte> buffer)
        {
            int bytesToRead = System.Math.Min(this.buffer.Available, buffer.Length);
            this.buffer.RemoveData(buffer[..bytesToRead], 0);
            return bytesToRead;
        }
    }
}
