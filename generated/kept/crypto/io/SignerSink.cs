using System;
using System.Threading;
using System.Threading.Tasks;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Crypto.IO
{
    /// <summary>A write-only stream that feeds the data written to it into a signer.</summary>
    public sealed class SignerSink
        : BaseOutputStream
    {
        private readonly ISigner m_signer;

        /// <summary>Create a new <see cref="SignerSink"/>.</summary>
        /// <param name="signer">The signer.</param>
        public SignerSink(ISigner signer)
        {
            m_signer = signer ?? throw new ArgumentNullException(nameof(signer));
        }

        /// <summary>Gets the signer.</summary>
        public ISigner Signer => m_signer;

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count)
        {
            Streams.ValidateBufferArguments(buffer, offset, count);

            if (count > 0)
            {
                m_signer.BlockUpdate(buffer, offset, count);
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
                m_signer.BlockUpdate(buffer);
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
            m_signer.Update(value);
        }
    }
}
