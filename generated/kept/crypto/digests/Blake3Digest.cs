using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Blake3Digest
: IDigest
    {

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            if (input.IsEmpty)
                return;

            /* Check that we are not outputting */
            if (outputting)
                throw new InvalidOperationException(ERR_OUTPUTTING);

            int pLen = input.Length;

            /* Process any bytes currently in the buffer */
            int remainingLen = 0; // left bytes of buffer
            if (thePos != 0)
            {
                /* Calculate space remaining in the buffer */
                remainingLen = BLOCKLEN - thePos;

                /* If there is sufficient space in the buffer */
                if (remainingLen >= pLen)
                {
                    /* Copy data into buffer and return */
                    input.CopyTo(theBuffer.AsSpan(thePos));
                    thePos += pLen;
                    return;
                }

                /* Fill the buffer */
                input[..remainingLen].CopyTo(theBuffer.AsSpan(thePos));

                /* Process the buffer */
                CompressBlock(theBuffer);

                /* Reset the buffer */
                thePos = 0;
                Arrays.Fill(theBuffer, 0);
            }

            /* process all blocks except the last one */
            int messagePos;
            int blockWiseLastPos = pLen - BLOCKLEN;
            for (messagePos = remainingLen; messagePos < blockWiseLastPos; messagePos += BLOCKLEN)
            {
                /* Process the buffer */
                CompressBlock(input[messagePos..]);
            }

            /* Fill the buffer with the remaining bytes of the message */
            input[messagePos..].CopyTo(theBuffer);
            thePos += pLen - messagePos;
        }

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            int digestSize = GetDigestSize();
            Check.OutputLength(output, digestSize, "output buffer too short");
            return OutputFinal(output[..digestSize]);
        }

        /// <inheritdoc/>
        public int OutputFinal(Span<byte> output)
        {
            int length = Output(output);
            Reset();
            return length;
        }

        /// <inheritdoc/>
        public int Output(Span<byte> output)
        {
            /* If we have not started outputting yet */
            if (!outputting)
            {
                /* Process the buffer */
                CompressFinalBlock(thePos);
            }

            int pOutOffset = 0, pOutLen = output.Length;
            /* Reject if there is insufficient Xof remaining */
            if (pOutLen < 0 || (outputAvailable >= 0 && pOutLen > outputAvailable))
                throw new ArgumentException("Insufficient bytes remaining");

            /* If we have some remaining data in the current buffer */
            int dataLeft = pOutLen;
            int outPos = pOutOffset;
            if (thePos < BLOCKLEN)
            {
                /* Copy data from current hash */
                int dataToCopy = System.Math.Min(dataLeft, BLOCKLEN - thePos);
                theBuffer.AsSpan(thePos, dataToCopy).CopyTo(output[outPos..]);

                /* Adjust counters */
                thePos += dataToCopy;
                outPos += dataToCopy;
                dataLeft -= dataToCopy;
            }

            /* Loop until we have completed the request */
            while (dataLeft > 0)
            {
                /* Calculate the next block */
                NextOutputBlock();

                /* Copy data from current hash */
                int dataToCopy = System.Math.Min(dataLeft, BLOCKLEN);
                theBuffer.AsSpan(0, dataToCopy).CopyTo(output[outPos..]);

                /* Adjust counters */
                thePos += dataToCopy;
                outPos += dataToCopy;
                dataLeft -= dataToCopy;
            }

            /* Adjust outputAvailable */
            outputAvailable -= pOutLen;

            /* Return the number of bytes transferred */
            return pOutLen;
        }

        private void CompressBlock(ReadOnlySpan<byte> block)
        {
            /* Initialise state and compress message */
            InitChunkBlock(BLOCKLEN, false);
            InitM(block);
            Compress();

            /* Adjust stack if we have completed a block */
            if (theCurrBytes == 0)
            {
                AdjustStack();
            }
        }
    }
}
