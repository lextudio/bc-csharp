using System;
using System.Threading;
using System.Threading.Tasks;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.IO
{
    /// <summary>A write-only stream that feeds the data written to it into a digest.</summary>
    public sealed class DigestSink
        : BaseOutputStream
    {
        private readonly IDigest m_digest;

        /// <summary>Create a new <see cref="DigestSink"/>.</summary>
        /// <param name="digest">The digest.</param>
        public DigestSink(IDigest digest)
        {
            m_digest = digest ?? throw new ArgumentNullException(nameof(digest));
        }

        /// <summary>Gets the digest.</summary>
        public IDigest Digest => m_digest;

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count)
        {
            Streams.ValidateBufferArguments(buffer, offset, count);

            if (count > 0)
            {
                m_digest.BlockUpdate(buffer, offset, count);
            }
        }

        /// <inheritdoc/>
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            return Streams.WriteAsyncDirect(this, buffer, offset, count, cancellationToken);
        }

        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (!buffer.IsEmpty)
            {
                m_digest.BlockUpdate(buffer);
            }
        }

        /// <inheritdoc/>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            return Streams.WriteAsyncDirect(this, buffer, cancellationToken);
        }

        /// <inheritdoc/>
        public override void WriteByte(byte value)
        {
            m_digest.Update(value);
        }
    }
}
