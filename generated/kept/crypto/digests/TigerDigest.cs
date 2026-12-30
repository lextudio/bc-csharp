using System;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class TigerDigest
: IDigest
    {
        private const int MyByteLength = 64;

        private const int    DigestLength = 24;

        private void ProcessWord(ReadOnlySpan<byte> b)
        {
            x[xOff++] = (long)Pack.LE_To_UInt64(b);

            if (xOff == x.Length)
            {
                ProcessBlock();
            }

            bOff = 0;
        }

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            int inOff = 0, length = input.Length;

            //
            // fill the current word
            //
            while ((bOff != 0) && (length > 0))
            {
                Update(input[inOff]);

                inOff++;
                length--;
            }

            //
            // process whole words.
            //
            while (length >= 8)
            {
                ProcessWord(input[inOff..]);

                inOff += 8;
                length -= 8;
                byteCount += 8;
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

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            Finish();

            Pack.UInt64_To_LE((ulong)a, output);
            Pack.UInt64_To_LE((ulong)b, output[8..]);
            Pack.UInt64_To_LE((ulong)c, output[16..]);

            Reset();

            return DigestLength;
        }
    }
}
