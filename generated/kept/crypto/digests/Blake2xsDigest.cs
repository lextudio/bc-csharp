using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class Blake2xsDigest
    {

        private const int DigestLength = 32;
        private const long MaxNumberBlocks = 1L << 32;

        /// <inheritdoc />
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            hash.BlockUpdate(input);
        }

        /// <summary>Close the digest, producing the final digest value.</summary>
        /// <remarks>
        ///  The <see cref="DoFinal(Span{byte})"/> call leaves the digest reset. 
        ///  Key, salt and personal string remain.
        /// </remarks>
        /// <param name="output">The output span to write the output bytes to.</param>
        /// <returns>The number of bytes written.</returns>
        public int DoFinal(Span<byte> output)
        {
            Check.OutputLength(output, digestLength, "output buffer too short");

            return OutputFinal(output[..digestLength]);
        }

        /// <summary>Close the digest, producing the final digest value.</summary>
        /// <remarks>
        ///  The <see cref="OutputFinal(Span{byte})"/> call leaves the digest reset. 
        ///  Key, salt and personal string remain.
        /// </remarks>
        /// <param name="output">The output span to write the output bytes to.</param>
        /// <returns>The number of bytes written.</returns>
        public int OutputFinal(Span<byte> output)
        {
            int ret = Output(output);

            Reset();

            return ret;
        }

        /// <summary>
        /// Start outputting the results of the final calculation for this digest. Unlike <see cref="DoFinal(Span{byte})"/>, this method
        /// will continue producing output until the Xof is explicitly reset, or signals otherwise.
        /// </summary>
        /// <param name="output">The output span to write the output bytes to.</param>
        /// <returns>The number of bytes written.</returns>
        public int Output(Span<byte> output)
        {
            int outLen = output.Length;
            if (h0 == null)
            {
                h0 = new byte[hash.GetDigestSize()];
                hash.DoFinal(h0);
            }

            if (digestLength != UnknownDigestLength)
            {
                if (digestPos + outLen > digestLength)
                    throw new ArgumentException("Output length is above the digest length");
            }
            else if (blockPos << 5 >= GetUnknownMaxLength())
            {
                throw new ArgumentException("Maximum length is 2^32 blocks of 32 bytes");
            }

            for (int i = 0; i < outLen; i++)
            {
                if (bufPos >= DigestLength)
                {
                    Blake2sDigest h = new Blake2sDigest(ComputeStepLength(), DigestLength, nodeOffset);
                    h.BlockUpdate(h0);

                    Arrays.Fill(buf, 0);
                    h.DoFinal(buf);
                    bufPos = 0;
                    nodeOffset++;
                    blockPos++;
                }
                output[i] = buf[bufPos];
                bufPos++;
                digestPos++;
            }

            return outLen;
        }
    }
}
