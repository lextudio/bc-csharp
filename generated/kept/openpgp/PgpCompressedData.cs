using System;
using System.IO;

using Org.BouncyCastle.Utilities.IO;
using Org.BouncyCastle.Utilities.IO.Compression;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class PgpCompressedData
    {

        // TODO Investigate consolidation with Utilities.IO.LimitedInputStream
        private class LimitedDecompressionStream
            : BaseInputStream
        {
            private readonly Stream m_stream;
            private long m_limit;

            internal LimitedDecompressionStream(Stream stream, long limit)
            {
                m_stream = stream;
                m_limit = limit;
            }

            public override int ReadByte()
            {
                // Only a single 'extra' byte will ever be read
                if (m_limit >= 0)
                {
                    int b = m_stream.ReadByte();
                    if (b < 0 || --m_limit >= 0)
                        return b;
                }

                throw new StreamOverflowException("decompressed data limit exceeded");
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                return Read(buffer.AsSpan(offset, count));
            }

            public override int Read(Span<byte> buffer)
            {
                // This will give correct exceptions/returns for strange lengths
                if (buffer.Length < 1)
                    return m_stream.Read(buffer);

                if (m_limit < 1)
                {
                    // Will either return EOF or throw exception
                    ReadByte();
                    return 0;
                }

                /*
                 * Limit the underlying request to 'm_limit' bytes. This ensures the caller will see the full 'limit'
                 * bytes before getting an exception. Also, only one extra byte will ever be read.
                 */
                int toRead = (int)System.Math.Min(m_limit, buffer.Length);
                int numRead = m_stream.Read(buffer[..toRead]);
                if (numRead > 0)
                {
                    m_limit -= numRead;
                }
                return numRead;
            }
        }
    }
}
