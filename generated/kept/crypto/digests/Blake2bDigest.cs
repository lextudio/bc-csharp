using System;
using System.Diagnostics;

using System.Runtime.CompilerServices;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Blake2bDigest
: IDigest
    {

        /// <inheritdoc />
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            if (input.IsEmpty)
                return;

            int remainingLength = 0; // left bytes of buffer

            if (bufferPos != 0)
            {
                // commenced, incomplete buffer

                // complete the buffer:
                remainingLength = BLOCK_LENGTH_BYTES - bufferPos;
                if (remainingLength >= input.Length)
                {
                    input.CopyTo(buffer.AsSpan(bufferPos));
                    bufferPos += input.Length;
                    return;
                }

                // full buffer + at least 1 byte
                input[..remainingLength].CopyTo(buffer.AsSpan(bufferPos));
                IncrementCounter(BLOCK_LENGTH_BYTES);
                Compress(buffer);
                bufferPos = 0;
                Array.Clear(buffer, 0, buffer.Length);// clear buffer
            }

            // process blocks except last block (also if last block is full)
            int blockWiseLastPos = input.Length - BLOCK_LENGTH_BYTES;
            int messagePos = remainingLength;
            while (messagePos < blockWiseLastPos)
            {
                // block wise 128 bytes without buffer:
                IncrementCounter(BLOCK_LENGTH_BYTES);
                Compress(input[messagePos..]);
                messagePos += BLOCK_LENGTH_BYTES;
            }

            // fill the buffer with left bytes, this might be a full block
            input[messagePos..].CopyTo(buffer.AsSpan());
            bufferPos += input.Length - messagePos;
        }
    }
}
