using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Encodings
{
    partial class OaepEncoding
    {

        /// <inheritdoc/>
        public string AlgorithmName => engine.AlgorithmName + "/OAEPPadding";
    }
}
