namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;

public partial class SM2KeyPairGenerator : ECKeyPairGenerator {
	public SM2KeyPairGenerator() : base("SM2KeyGen") {
	}

	protected override bool IsOutOfRangeD(BigInteger d, BigInteger n) {
		return d.CompareTo(IECConstants.ONE) < 0 || (d.CompareTo(n.Subtract(BigIntegers.One)) >= 0);
	}
}
