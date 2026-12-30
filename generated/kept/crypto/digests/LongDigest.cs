using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class LongDigest
: IDigest
    {

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            int inOff = 0;
            int length = input.Length;

            //
            // fill the current word
            //
            while ((xBufOff != 0) && (length > 0))
            {
                Update(input[inOff]);

                inOff++;
                length--;
            }

            //
            // process whole words.
            //
            while (length >= xBuf.Length)
            {
                ProcessWord(input.Slice(inOff, xBuf.Length));

                inOff += xBuf.Length;
                length -= xBuf.Length;
                byteCount1 += xBuf.Length;
            }

            //
            // load in the remainder.
            //
            while (length > 0)
            {
                Update(input[inOff]);

                inOff++;
                length--;
            }
        }
    }
}
