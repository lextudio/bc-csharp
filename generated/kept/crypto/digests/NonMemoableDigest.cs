using System;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class NonMemoableDigest
: IDigest
    {

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            mBaseDigest.BlockUpdate(input);
        }

        /// <inheritdoc/>
        public virtual int DoFinal(Span<byte> output)
        {
            return mBaseDigest.DoFinal(output);
        }
    }
}
