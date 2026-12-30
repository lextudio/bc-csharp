using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class TupleHash
: IDigest
    {

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            XofUtilities.EncodeTo(cshake, input);
        }

        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            return OutputFinal(output[..GetDigestSize()]);
        }

        /// <inheritdoc/>
        public virtual int OutputFinal(Span<byte> output)
        {
            if (firstOutput)
            {
                WrapUp(GetDigestSize());
            }

            int rv = cshake.OutputFinal(output);

            Reset();

            return rv;
        }

        /// <inheritdoc/>
        public virtual int Output(Span<byte> output)
        {
            if (firstOutput)
            {
                WrapUp(0);
            }

            return cshake.Output(output);
        }
    }
}
