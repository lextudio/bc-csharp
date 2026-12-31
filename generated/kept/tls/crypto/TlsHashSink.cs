using System;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Tls.Crypto
{
    /// <summary>A stream that writes everything to a TLS hash.</summary>
    public class TlsHashSink
        : BaseOutputStream
    {
        private readonly ITlsHash m_hash;

        /// <summary>Create a new <see cref="TlsHashSink"/>.</summary>
        /// <param name="hash">The hash.</param>
        public TlsHashSink(ITlsHash hash)
        {
            this.m_hash = hash;
        }

        /// <summary>Gets the hash.</summary>
        public virtual ITlsHash Hash
        {
            get { return m_hash; }
        }

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count)
        {
            Streams.ValidateBufferArguments(buffer, offset, count);

            if (count > 0)
            {
                m_hash.Update(buffer, offset, count);
            }
        }

        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (!buffer.IsEmpty)
            {
                m_hash.Update(buffer);
            }
        }

        /// <inheritdoc/>
        public override void WriteByte(byte value)
        {
            m_hash.Update(new byte[]{ value }, 0, 1);
        }
    }
}
