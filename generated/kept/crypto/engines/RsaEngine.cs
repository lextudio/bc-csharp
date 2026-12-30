using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class RsaEngine
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return "RSA"; }
        }
    }
}
