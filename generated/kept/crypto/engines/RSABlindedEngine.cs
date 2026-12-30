using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class RsaBlindedEngine
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return "RSA"; }
        }
    }
}
