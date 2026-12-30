using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class Gost3410Signer
: IDsa
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return "GOST3410"; }
        }
    }
}
