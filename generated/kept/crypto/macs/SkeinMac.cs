using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Macs
{
    partial class SkeinMac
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
