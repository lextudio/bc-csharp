namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

internal partial class ECUtilities {
	internal static BigInteger GenerateK(BigInteger n, SecureRandom random) {
		int nBitLength = n.BitLength();
		BigInteger k;
		do {
			k = BigIntegers.CreateRandomBigInteger(nBitLength, random);
		} while (k.Equals(IECConstants.ZERO) || (k.CompareTo(n) >= 0));
		return k;
	}
}
