using System;
using System.Buffers;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class KeyParameter
    {
        /// <summary>Create a key parameter by filling a new key of the given length via a callback.</summary>
        /// <param name="length">The length of the key in bytes.</param>
        /// <param name="state">The state to pass to the callback.</param>
        /// <param name="action">The callback that fills the key.</param>
        /// <returns>The key parameter.</returns>
        public static KeyParameter Create<TState>(int length, TState state, SpanAction<byte, TState> action)
        {
            if (action == null)
                throw new ArgumentNullException(nameof(action));
            if (length < 1)
                throw new ArgumentOutOfRangeException(nameof(length));

            KeyParameter result = new KeyParameter(length);
            action(result.key, state);
            return result;
        }

        /// <summary>Copy the key to a buffer.</summary>
        /// <param name="buf">The buffer to copy to.</param>
        /// <param name="off">The offset into <paramref name="buf"/> at which to start writing.</param>
        /// <param name="len">The number of bytes expected, which must equal the key length.</param>
        public void CopyKeyTo(byte[] buf, int off, int len) => Arrays.CopyBufferToSegment(key, buf, off, len);

        internal bool FixedTimeEquals(byte[] data) => Arrays.FixedTimeEquals(key, data);

        internal ReadOnlySpan<byte> InternalKey => key;
    }
}
