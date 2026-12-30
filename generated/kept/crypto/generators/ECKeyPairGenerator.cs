using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Generators
{
    partial class ECKeyPairGenerator
    {

        private static BigInteger GeneratePrivateScalar(BigInteger n, SecureRandom random)
        {
            int minWeight = n.BitLength >> 2;

            for (;;)
            {
                var d = new BigInteger(n.BitLength, random);

                if (d.CompareTo(BigInteger.One) < 0 || d.CompareTo(n) >= 0)
                    continue;

                if (WNafUtilities.GetNafWeight(d) < minWeight)
                    continue;

                return d;
            }
        }

        private static ECPublicKeyParameters GetCorrespondingPublicKey(ECPrivateKeyParameters privateKey,
            ECMultiplier multiplier)
        {
            ECDomainParameters dp = privateKey.Parameters;
            ECPoint q = multiplier.Multiply(dp.G, privateKey.D);
            return new ECPublicKeyParameters(privateKey.AlgorithmName, q, dp);
        }
    }
}
