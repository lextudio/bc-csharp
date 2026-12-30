namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/*
 * Version hook for the private exponentiations of {@link RSACoreEngine}.
 * <p>
 * This base copy uses {@link BigIntegers#modOddPow(BigInteger, BigInteger, BigInteger)}. Its twin in
 * prov/src/main/jdk1.11 uses {@link BigInteger#modPow(BigInteger, BigInteger)} on Java 11 and later.
 * The two copies must keep the same members with the same signatures, and nothing else: callers in
 * the base tree are paired with whichever copy the runtime selects.
 * </p>
 */
internal partial class RsaExponentiation {
	/*
	 * Return x<sup>e</sup> mod m for a non-negative x and a non-negative e.
	 */
	internal static BigInteger ModPow(BigInteger x, BigInteger e, BigInteger m) {
		// only a malformed key has an even modulus here, and it is left to fail as it always did
		if (!m.TestBit(0) || m.CompareTo(BigIntegers.One) <= 0) {
			return x.ModPow(e, m);
		}
		return BigIntegers.ModOddPow(m, x, e);
	}
}
