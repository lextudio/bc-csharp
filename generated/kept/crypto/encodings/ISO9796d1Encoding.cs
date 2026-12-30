using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Encodings
{
    partial class ISO9796d1Encoding
    {

        /// <inheritdoc/>
        public string AlgorithmName => engine.AlgorithmName + "/ISO9796-1Padding";
    }
}
