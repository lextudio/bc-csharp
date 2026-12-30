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

        // GOST R 34.10-94, as RFC 5832 for 2001: m = H(M) mod q, and m = 0 becomes 1. Otherwise a signature over such a
        // digest is s = x * r, giving up the private key as s * r^-1, and verification accepts r = 1 with any s.
        private static BigInteger CalculateM(BigInteger q, byte[] message)
        {
            BigInteger m = new BigInteger(1, message, bigEndian: false).Mod(q);
            return m.SignValue == 0 ? BigInteger.One : m;
        }
    }
}
