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

        // RFC 5832 / RFC 7091 sec. 6.1 step 2 and sec. 6.2 step 3: e = alpha mod q, and e = 0 becomes 1. Otherwise a
        // signature over such a digest is s = d * r, giving up the private key as s * r^-1.
        private static BigInteger CalculateE(BigInteger n, byte[] message)
        {
            BigInteger e = new BigInteger(1, message, bigEndian: false).Mod(n);
            return e.SignValue == 0 ? BigInteger.One : e;
        }
    }
}
