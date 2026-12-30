namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

internal partial class DHParametersHelper {
	//    private static final BigInteger ONE = BigInteger.valueOf(1);
	private static readonly BigInteger Two = BigInteger.ValueOf(2);

	private static readonly BigInteger Twelve = BigInteger.ValueOf(12);

	private static readonly BigInteger TwentyFour = BigInteger.ValueOf(24);

	/*
	 * Finds a pair of prime BigInteger's {p, q: p = 2q + 1}
	 *
	 * (see: Handbook of Applied Cryptography 4.86)
	 *
	 * If forGenerator2 is true, the returned p will also have 2 as a quadratic residue.
	 */
	internal static BigInteger[] GenerateSafePrimes(int bitLength, int certainty, SecureRandom random, bool forGenerator2) {
		if (bitLength < 64) {
			throw new System.ArgumentException("size < 64");
		}
		int lowBitsSet = 0x03;
		int inc3 = 4;
		BigInteger step = Twelve;
		if (forGenerator2) {
			// When selecting p,q so that g == 2 will generate the order q subgroup, we want p === 7 mod 8
			lowBitsSet = 0x07;
			inc3 = -8;
			step = TwentyFour;
		}
		int minWeight = bitLength >>> 2;
		int byteLength = (bitLength + 7) / 8;
		int extraBits = byteLength * 8 - bitLength;
		byte[] bytes = new byte[byteLength];
		for (; ; ) {
			random.NextBytes(bytes);
			// strip off excess bits, set MSB and LSB
			bytes[0] = (byte)(((sbyte)bytes[0] & (0xFF >>> extraBits)) | (0x80 >>> extraBits));
			bytes[bytes.Length - 1] = unchecked((byte)(bytes[bytes.Length - 1] | (lowBitsSet)));
			BigInteger p = new BigInteger(1, bytes);
			// Check p mod 3
			int pMod3 = BigIntegers.IntValueExact(p.Mod(BigInteger.ValueOf(3)));
			if (pMod3 != 2) {
				// Result will be p === 11 mod 12 (forGenerator2 => p === 23 mod 24)
				p = p.Add(BigInteger.ValueOf((2 - pMod3) * inc3));
			}
			int count = 0;
			while (++count <= 256 && p.BitLength() == bitLength) {
				// Check for small factors in p and q simultaneously
				if (!HasAnySmallFactorsSafe(p)) {
					if (!BigIntegers.HasAnySmallFactors(p)) {
						BigInteger q = p.ShiftRight(1);
						if (!BigIntegers.HasAnySmallFactors(q)) {
							// NOTE: Pocklington criterion: Fermat test suffices to prove p prime given q is prime
							if (Two.ModPow(p, p).Equals(Two)) {
								if (q.IsProbablePrime(certainty)) {
									/*
									 * Require a minimum weight of the NAF representation, since low-weight primes may
									 * be weak against a version of the number-field-sieve for the
									 * discrete-logarithm-problem.
									 *
									 * See "The number field sieve for integers of low weight", Oliver Schirokauer.
									 */
									if (WNafUtilities.GetNafWeight(p) >= minWeight) {
										return new BigInteger[] { p, q };
									}
								}
							}
							// Start from a new random value
							break;
						}
					}
				}
				p = p.Add(step);
			}
		}
	}

	private static bool HasAnySmallFactorsSafe(BigInteger x) {
		/*
		 * Bundle trial divisors into ~32-bit moduli then use fast tests on the ~32-bit remainders.
		 * We check for remainders: 0 => n|p, 1 => n|((p-1)/2)
		 */
		int m = 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29;
		int r = BigIntegers.IntValueExact(x.Mod(BigInteger.ValueOf(m)));
		if ((r % 5) < 2 || (r % 7) < 2 || (r % 11) < 2 || (r % 13) < 2 || (r % 17) < 2 || (r % 19) < 2 || (r % 23) < 2 || (r % 29) < 2) {
			return true;
		}
		m = 31 * 37 * 41 * 43 * 47;
		r = BigIntegers.IntValueExact(x.Mod(BigInteger.ValueOf(m)));
		if ((r % 31) < 2 || (r % 37) < 2 || (r % 41) < 2 || (r % 43) < 2 || (r % 47) < 2) {
			return true;
		}
		m = 53 * 59 * 61 * 67 * 71;
		r = BigIntegers.IntValueExact(x.Mod(BigInteger.ValueOf(m)));
		if ((r % 53) < 2 || (r % 59) < 2 || (r % 61) < 2 || (r % 67) < 2 || (r % 71) < 2) {
			return true;
		}
		return false;
	}
}
