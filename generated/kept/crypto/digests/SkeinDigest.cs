using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Digests
{
    partial class SkeinDigest
: IDigest
    {

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input)
        {
            engine.BlockUpdate(input);
        }

        /// <inheritdoc/>
        public int DoFinal(Span<byte> output)
        {
            return engine.DoFinal(output);
        }
    }
}
