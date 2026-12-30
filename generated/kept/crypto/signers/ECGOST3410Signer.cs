using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class ECGost3410Signer
: IDsa
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName
        {
            get { return key.AlgorithmName; }
        }
    }
}
