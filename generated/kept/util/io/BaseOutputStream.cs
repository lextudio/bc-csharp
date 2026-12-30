using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Org.BouncyCastle.Utilities.IO
{
    /// <summary>
    /// Base class for output streams that need only implement <c>WriteByte</c>: the stream is write-only and
    /// non-seekable.
    /// </summary>
    public abstract class BaseOutputStream
        : Stream
    {
        /// <inheritdoc/>
        public sealed override bool CanRead { get { return false; } }
        /// <inheritdoc/>
        public sealed override bool CanSeek { get { return false; } }
        /// <inheritdoc/>
        public sealed override bool CanWrite { get { return true; } }

        /// <inheritdoc/>
        // TODO[api] sealed
        public override void CopyTo(Stream destination, int bufferSize) { throw new NotSupportedException(); }

        /// <inheritdoc/>
        // TODO[api] sealed
        public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
        {
            throw new NotSupportedException();
        }

        /// <inheritdoc/>
        public override void Flush() {}
        /// <inheritdoc/>
        public sealed override long Length { get { throw new NotSupportedException(); } }
        /// <inheritdoc/>
        public sealed override long Position
        {
            get { throw new NotSupportedException(); }
            set { throw new NotSupportedException(); }
        }
        /// <inheritdoc/>
        public sealed override int Read(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        /// <inheritdoc/>
        public sealed override int Read(Span<byte> buffer) { throw new NotSupportedException(); }
        /// <inheritdoc/>
        // TODO[api] sealed
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            throw new NotSupportedException();
        }
        /// <inheritdoc/>
        // TODO[api] ReadByte
        public sealed override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        /// <inheritdoc/>
        public sealed override void SetLength(long value) { throw new NotSupportedException(); }

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count)
        {
            Streams.ValidateBufferArguments(buffer, offset, count);

            for (int i = 0; i < count; ++i)
            {
                WriteByte(buffer[offset + i]);
            }
        }

        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            int count = buffer.Length;
            for (int i = 0; i < count; ++i)
            {
                WriteByte(buffer[i]);
            }
        }

        /// <inheritdoc/>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            return Streams.WriteAsync(this, buffer, cancellationToken);
        }

        /// <summary>Write all the bytes of an array to the stream.</summary>
        /// <param name="buffer">The bytes to write.</param>
        public virtual void Write(params byte[] buffer)
        {
            Write(buffer, 0, buffer.Length);
        }
    }
}
