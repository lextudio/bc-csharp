using System;
using System.IO;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers.SlhDsa;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class SlhDsaSigner
    {

        /// <inheritdoc/>
        public void BlockUpdate(ReadOnlySpan<byte> input) => buffer.Write(input);
    }
}
