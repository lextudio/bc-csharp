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
using NaccacheSternKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.NaccacheSternKeyGenerationParameters;
using NaccacheSternKeyParameters = Org.BouncyCastle.Crypto.Parameters.NaccacheSternKeyParameters;
using NaccacheSternPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.NaccacheSternPrivateKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Key generation parameters for NaccacheStern cipher. For details on this cipher, please see
///
/// https://www.gemplus.com/smart/rd/publications/pdf/NS98pkcs.pdf
/// </summary>
public partial class NaccacheSternKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	// No 2: p - 1 and q - 1 are both even, so g^(phi(n) / 2) = 1 for every g, and the search for g
	// below would never end (decryption could not recover the plaintext modulo 2 either)
	private static int[] smallPrimes = new int[] { 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541, 547, 557 };

	private NaccacheSternKeyGenerationParameters param;

	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	// JDK 1.1 compatibility
	/*
	 * (non-Javadoc)
	 *
	 * @see org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator#init(org.bouncycastle.crypto.KeyGenerationParameters)
	 */
	public virtual void Init(KeyGenerationParameters param) {
		this.param = (NaccacheSternKeyGenerationParameters)param;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("NaccacheStern KeyGen", ConstraintUtils.BitsOfSecurityForFF(param.Strength), param, CryptoServicePurpose.Keygen));
	}

	/*
	 * (non-Javadoc)
	 *
	 * @see org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator#generateKeyPair()
	 */
	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		int strength = param.Strength;
		SecureRandom rand = param.Random;
		int certainty = param.Certainty;
		bool debug = param.IsDebug;
		if (debug) {
			// -DM System.out.println
			JavaSystem.@out.Println("Fetching first " + param.CntSmallPrimes + " primes.");
		}
		Vector<object> smallPrimes = FindFirstPrimes(param.CntSmallPrimes);
		smallPrimes = PermuteList(smallPrimes, rand);
		BigInteger u = ONE;
		BigInteger v = ONE;
		for (int i = 0; i < smallPrimes.Size() / 2; i++) {
			u = u.Multiply((BigInteger)smallPrimes.ElementAt(i));
		}
		for (int i = smallPrimes.Size() / 2; i < smallPrimes.Size(); i++) {
			v = v.Multiply((BigInteger)smallPrimes.ElementAt(i));
		}
		BigInteger sigma = u.Multiply(v);
		// n = (2 a u p_ + 1 ) ( 2 b v q_ + 1)
		// -> |n| = strength
		// |2| = 1 in bits
		// -> |a| * |b| = |n| - |u| - |v| - |p_| - |q_| - |2| -|2|
		// remainingStrength = strength - sigma.bitLength() - p_.bitLength() -
		// q_.bitLength() - 1 -1
		int remainingStrength = strength - sigma.BitLength() - 48;
		BigInteger a = GeneratePrime(remainingStrength / 2 + 1, certainty, rand);
		BigInteger b = GeneratePrime(remainingStrength / 2 + 1, certainty, rand);
		BigInteger p_;
		BigInteger q_;
		BigInteger p;
		BigInteger q;
		long tries = 0;
		if (debug) {
			// -DM System.out.println
			JavaSystem.@out.Println("generating p and q");
		}
		BigInteger _2au = a.Multiply(u).ShiftLeft(1);
		BigInteger _2bv = b.Multiply(v).ShiftLeft(1);
		BigInteger n;
		for (; ; ) {
			tries++;
			p_ = GeneratePrime(24, certainty, rand);
			p = p_.Multiply(_2au).Add(ONE);
			if (!p.IsProbablePrime(certainty)) {
				continue;
			}
			for (; ; ) {
				q_ = GeneratePrime(24, certainty, rand);
				if (p_.Equals(q_)) {
					continue;
				}
				q = q_.Multiply(_2bv).Add(ONE);
				if (q.IsProbablePrime(certainty)) {
					break;
				}
			}
			if (!BigIntegers.ModOddIsCoprime(p_.Multiply(q_), sigma)) {
				// System.out.println("sigma.gcd(p_.mult(q_)) != 1!\n p_: " + p_
				// +"\n q_: "+ q_ );
				continue;
			}
			n = p.Multiply(q);
			if (n.BitLength() >= strength) {
				break;
			}
			if (debug) {
				// -DM System.out.println
				JavaSystem.@out.Println("key size too small. Should be " + strength + " but is actually " + p.Multiply(q).BitLength());
			}
		}
		if (debug) {
			// -DM System.out.println
			JavaSystem.@out.Println("needed " + tries + " tries to generate p and q.");
		}
		BigInteger phi_n = p.Subtract(ONE).Multiply(q.Subtract(ONE));
		BigInteger g;
		tries = 0;
		if (debug) {
			// -DM System.out.println
			JavaSystem.@out.Println("generating g");
		}
		for (; ; ) {
			Vector<object> gParts = new Vector<object>();
			for (int ind = 0; ind != smallPrimes.Size(); ind++) {
				BigInteger i = (BigInteger)smallPrimes.ElementAt(ind);
				BigInteger e = phi_n.Divide(i);
				for (; ; ) {
					tries++;
					g = BigIntegers.CreateRandomPrime(strength, certainty, rand);
					if (g.ModPow(e, n).Equals(ONE)) {
						continue;
					}
					gParts.AddElement(g);
					break;
				}
			}
			g = ONE;
			for (int i = 0; i < smallPrimes.Size(); i++) {
				g = g.Multiply(((BigInteger)gParts.ElementAt(i)).ModPow(sigma.Divide((BigInteger)smallPrimes.ElementAt(i)), n)).Mod(n);
			}
			// make sure that g is not divisible by p_i or q_i
			bool divisible = false;
			for (int i = 0; i < smallPrimes.Size(); i++) {
				if (g.ModPow(phi_n.Divide((BigInteger)smallPrimes.ElementAt(i)), n).Equals(ONE)) {
					if (debug) {
						// -DM System.out.println
						JavaSystem.@out.Println("g has order phi(n)/" + smallPrimes.ElementAt(i) + "\n g: " + g);
					}
					divisible = true;
					break;
				}
			}
			if (divisible) {
				continue;
			}
			// make sure that g has order > phi_n/4
			if (g.ModPow(phi_n.Divide(BigInteger.ValueOf(4)), n).Equals(ONE)) {
				if (debug) {
					// -DM System.out.println
					JavaSystem.@out.Println("g has order phi(n)/4\n g:" + g);
				}
				continue;
			}
			if (g.ModPow(phi_n.Divide(p_), n).Equals(ONE)) {
				if (debug) {
					// -DM System.out.print
					JavaSystem.@out.Println("g has order phi(n)/p'\n g: " + g);
				}
				continue;
			}
			if (g.ModPow(phi_n.Divide(q_), n).Equals(ONE)) {
				if (debug) {
					// -DM System.out.print
					JavaSystem.@out.Println("g has order phi(n)/q'\n g: " + g);
				}
				continue;
			}
			if (g.ModPow(phi_n.Divide(a), n).Equals(ONE)) {
				if (debug) {
					// -DM System.out.print
					JavaSystem.@out.Println("g has order phi(n)/a\n g: " + g);
				}
				continue;
			}
			if (g.ModPow(phi_n.Divide(b), n).Equals(ONE)) {
				if (debug) {
					// -DM System.out.print
					JavaSystem.@out.Println("g has order phi(n)/b\n g: " + g);
				}
				continue;
			}
			break;
		}
		// -DM 15 System.out.print
		if (debug) {
			JavaSystem.@out.Println("needed " + tries + " tries to generate g");
			JavaSystem.@out.Println();
			JavaSystem.@out.Println("found new NaccacheStern cipher variables:");
			JavaSystem.@out.Println("smallPrimes: " + smallPrimes);
			JavaSystem.@out.Println("sigma:...... " + sigma + " (" + sigma.BitLength() + " bits)");
			JavaSystem.@out.Println("a:.......... " + a);
			JavaSystem.@out.Println("b:.......... " + b);
			JavaSystem.@out.Println("p':......... " + p_);
			JavaSystem.@out.Println("q':......... " + q_);
			JavaSystem.@out.Println("p:.......... " + p);
			JavaSystem.@out.Println("q:.......... " + q);
			JavaSystem.@out.Println("n:.......... " + n);
			JavaSystem.@out.Println("phi(n):..... " + phi_n);
			JavaSystem.@out.Println("g:.......... " + g);
			JavaSystem.@out.Println();
		}
		return new AsymmetricCipherKeyPair(new NaccacheSternKeyParameters(false, g, n, sigma.BitLength()), new NaccacheSternPrivateKeyParameters(g, n, sigma.BitLength(), Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Math.BigInteger>(smallPrimes), phi_n));
	}

	private static BigInteger GeneratePrime(int bitLength, int certainty, SecureRandom rand) {
		BigInteger p_ = BigIntegers.CreateRandomPrime(bitLength, certainty, rand);
		while (p_.BitLength() != bitLength) {
			p_ = BigIntegers.CreateRandomPrime(bitLength, certainty, rand);
		}
		return p_;
	}

	/// <summary>
	/// Generates a permuted ArrayList from the original one. The original List
	/// is not modified
	/// </summary>
	/// <param name="arr">the ArrayList to be permuted</param>
	/// <param name="rand">the source of Randomness for permutation</param>
	/// <returns>a new ArrayList with the permuted elements.</returns>
	private static Vector<object> PermuteList(Vector<object> arr, SecureRandom rand) {
		Vector<object> retval = new Vector<object>();
		Vector<object> tmp = new Vector<object>();
		for (int i = 0; i < arr.Size(); i++) {
			tmp.AddElement(arr.ElementAt(i));
		}
		retval.AddElement(tmp.ElementAt(0));
		tmp.RemoveElementAt(0);
		while (tmp.Size() != 0) {
			retval.InsertElementAt(tmp.ElementAt(0), GetInt(rand, retval.Size() + 1));
			tmp.RemoveElementAt(0);
		}
		return retval;
	}

	private static int GetInt(SecureRandom rand, int n) {
		if ((n & -n) == n) {
			return (int)((n * (long)(rand.NextInt() & 0x7fffffff)) >> 31);
		}
		int bits;
		int val;
		do {
			bits = rand.NextInt() & 0x7fffffff;
			val = bits % n;
		} while (bits - val + (n - 1) < 0);
		return val;
	}

	/// <summary>Finds the first 'count' primes starting with 3</summary>
	/// <param name="count">the number of primes to find</param>
	/// <returns>a vector containing the found primes as Integer</returns>
	private static Vector<object> FindFirstPrimes(int count) {
		Vector<object> primes = new Vector<object>(count);
		for (int i = 0; i != count; i++) {
			primes.AddElement(BigInteger.ValueOf(smallPrimes[i]));
		}
		return primes;
	}
}
