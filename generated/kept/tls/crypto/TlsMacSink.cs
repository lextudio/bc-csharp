using System;

using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Tls.Crypto
{
    /// <summary>A stream that writes everything to a TLS MAC.</summary>
    public class TlsMacSink
        : BaseOutputStream
    {
        private readonly ITlsMac m_mac;

        /// <summary>Create a new <see cref="TlsMacSink"/>.</summary>
        /// <param name="mac">The MAC.</param>
        public TlsMacSink(ITlsMac mac)
        {
            this.m_mac = mac;
        }

        /// <summary>Gets the mac.</summary>
        public virtual ITlsMac Mac
        {
            get { return m_mac; }
        }

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count)
        {
            Streams.ValidateBufferArguments(buffer, offset, count);

            if (count > 0)
            {
                m_mac.Update(buffer, offset, count);
            }
        }

        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            if (!buffer.IsEmpty)
            {
                m_mac.Update(buffer);
            }
        }

        /// <inheritdoc/>
        public override void WriteByte(byte value)
        {
            m_mac.Update(new byte[]{ value }, 0, 1);
        }
    }
}
