namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ConstraintUtils = Org.BouncyCastle.Crypto.Constraints.ConstraintUtils;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using Primes = Org.BouncyCastle.Math.Primes;
using RsaKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyGenerationParameters;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using RsaPrivateCrtKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaPrivateCrtKeyParameters;
using WNafUtilities = Org.BouncyCastle.Math.EC.Multiplier.WNafUtilities;

/// <summary>an RSA key pair generator.</summary>
public partial class RsaKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private static readonly BigInteger One = BigInteger.ValueOf(1);

	private RsaKeyGenerationParameters parameters;

	public virtual void Init(KeyGenerationParameters param) {
		this.parameters = param as RsaKeyGenerationParameters ?? new RsaKeyGenerationParameters(BigInteger.ValueOf(0x10001), param.Random, param.Strength, 100);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("RSAKeyGen", ConstraintUtils.BitsOfSecurityForFF(param.Strength), null, CryptoServicePurpose.Keygen));
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		AsymmetricCipherKeyPair result = null;
		bool done = false;
		//
		// p and q values should have a length of half the strength in bits
		//
		int strength = parameters.Strength;
		int pbitlength = (strength + 1) / 2;
		int qbitlength = strength - pbitlength;
		int mindiffbits = (strength / 2) - 100;
		if (mindiffbits < strength / 3) {
			mindiffbits = strength / 3;
		}
		int minWeight = strength >> 2;
		// d lower bound is 2^(strength / 2)
		BigInteger dLowerBound = BigInteger.ValueOf(2).Pow(strength / 2);
		// squared bound (sqrt(2)*2^(nlen/2-1))^2
		BigInteger squaredBound = One.ShiftLeft(strength - 1);
		// 2^(nlen/2 - 100)
		BigInteger minDiff = One.ShiftLeft(mindiffbits);
		while (!done) {
			BigInteger p;
			BigInteger q;
			BigInteger n;
			BigInteger d;
			BigInteger e;
			BigInteger pSub1;
			BigInteger qSub1;
			BigInteger gcd;
			BigInteger lcm;
			e = parameters.PublicExponent;
			p = ChooseRandomPrime(pbitlength, e, squaredBound);
			//
			// generate a modulus of the required length
			//
			for (; ; ) {
				q = ChooseRandomPrime(qbitlength, e, squaredBound);
				// p and q should not be too close together (or equal!)
				BigInteger diff = q.Subtract(p).Abs();
				if (diff.BitLength() < mindiffbits || diff.CompareTo(minDiff) <= 0) {
					continue;
				}
				//
				// calculate the modulus
				//
				n = p.Multiply(q);
				if (n.BitLength() != strength) {
					//
					// if we get here our primes aren't big enough, make the largest
					// of the two p and try again
					//
					p = p.Max(q);
					continue;
				}
				/*
				 * Require a minimum weight of the NAF representation, since low-weight composites may
				 * be weak against a version of the number-field-sieve for factoring.
				 *
				 * See "The number field sieve for integers of low weight", Oliver Schirokauer.
				 */
				if (WNafUtilities.GetNafWeight(n) < minWeight) {
					p = ChooseRandomPrime(pbitlength, e, squaredBound);
					continue;
				}
				break;
			}
			if (p.CompareTo(q) < 0) {
				gcd = p;
				p = q;
				q = gcd;
			}
			pSub1 = p.Subtract(One);
			qSub1 = q.Subtract(One);
			gcd = pSub1.Gcd(qSub1);
			lcm = pSub1.Divide(gcd).Multiply(qSub1);
			//
			// calculate the private exponent
			//
			d = e.ModInverse(lcm);
			if (d.CompareTo(dLowerBound) <= 0) {
				continue;
			}
			else {
				done = true;
			}
			//
			// calculate the CRT factors
			//
			BigInteger dP;
			BigInteger dQ;
			BigInteger qInv;
			dP = d.Remainder(pSub1);
			dQ = d.Remainder(qSub1);
			qInv = BigIntegers.ModOddInverse(p, q);
			result = new AsymmetricCipherKeyPair(new RsaKeyParameters(false, n, e, true), new RsaPrivateCrtKeyParameters(n, e, d, p, q, dP, dQ, qInv, true));
		}
		return result;
	}

	/// <summary>Choose a random prime value for use with RSA</summary>
	/// <param name="bitlength">the bit-length of the returned prime</param>
	/// <param name="e">the RSA public exponent</param>
	/// <returns>A prime p, with (p-1) relatively prime to e</returns>
	protected virtual BigInteger ChooseRandomPrime(int bitlength, BigInteger e, BigInteger sqrdBound) {
		for (int i = 0; i != 5 * bitlength; i++) {
			BigInteger p = BigIntegers.CreateRandomPrime(bitlength, 1, parameters.Random);
			if (p.Mod(e).Equals(One)) {
				continue;
			}
			if (p.Multiply(p).CompareTo(sqrdBound) < 0) {
				continue;
			}
			if (!IsProbablePrime(p)) {
				continue;
			}
			if (!e.Gcd(p.Subtract(One)).Equals(One)) {
				continue;
			}
			return p;
		}
		throw new System.InvalidOperationException("unable to generate prime number for RSA key");
	}

	protected virtual bool IsProbablePrime(BigInteger x) {
		int iterations = GetNumberOfIterations(x.BitLength(), parameters.Certainty);
		/*
		 * Primes class for FIPS 186-4 C.3 primality checking
		 */
		return !Primes.HasAnySmallFactors(x) && Primes.IsMRProbablePrime(x, parameters.Random, iterations);
	}

	private static int GetNumberOfIterations(int bits, int certainty) {
		/*
		 * NOTE: We enforce a minimum 'certainty' of 100 for bits >= 1024 (else 80). Where the
		 * certainty is higher than the FIPS 186-4 tables (C.2/C.3) cater to, extra iterations
		 * are added at the "worst case rate" for the excess.
		 */
		if (bits >= 1536) {
			return certainty <= 100 ? 3 : certainty <= 128 ? 4 : 4 + (certainty - 128 + 1) / 2;
		}
		else if (bits >= 1024) {
			return certainty <= 100 ? 4 : certainty <= 112 ? 5 : 5 + (certainty - 112 + 1) / 2;
		}
		else if (bits >= 512) {
			return certainty <= 80 ? 5 : certainty <= 100 ? 7 : 7 + (certainty - 100 + 1) / 2;
		}
		else {
			return certainty <= 80 ? 40 : 40 + (certainty - 80 + 1) / 2;
		}
	}
}
