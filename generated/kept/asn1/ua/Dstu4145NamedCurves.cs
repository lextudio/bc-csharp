using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.UA
{
    partial class Dstu4145NamedCurves
    {
        private static readonly BigInteger Zero = BigInteger.Zero;
        private static readonly BigInteger One = BigInteger.One;
        private static readonly BigInteger Two = BigInteger.Two;
        private static readonly BigInteger Four = BigInteger.Four;

        private const int CurveCount = 10;
        private static readonly ECDomainParameters[] DomainParameters = new ECDomainParameters[CurveCount];
        private static readonly DerObjectIdentifier[] Oids = new DerObjectIdentifier[CurveCount];

        //All named curves have the following oid format: 1.2.804.2.1.1.1.1.3.1.1.2.X
        //where X is the curve number 0-9
        private static readonly DerObjectIdentifier OidBase = UAObjectIdentifiers.dstu4145le.Branch("2");
    }
}
