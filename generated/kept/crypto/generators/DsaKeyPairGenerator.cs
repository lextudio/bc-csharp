using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class DsaKeyPairGenerator
    {
        private static readonly BigInteger One = BigInteger.One;

        internal static BigInteger CalculatePublicKey(DsaParameters parameters, BigInteger x) =>
            parameters.G.ModPow(x, parameters.P);
    }
}
