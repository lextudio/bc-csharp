using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers.MLDsa;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class MLDsaSigner
    {

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input) => msgDigest.BlockUpdate(input);
    }
}
