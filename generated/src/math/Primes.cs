namespace Org.BouncyCastle.Math;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>Utility methods for generating primes and testing for primality.</summary>
public abstract partial class Primes {
	public static readonly int SmallFactorLimit = 211;

	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private static readonly BigInteger TWO = BigInteger.ValueOf(2);

	private static readonly BigInteger THREE = BigInteger.ValueOf(3);

	/// <summary>
	/// Used to return the output from the
	/// <see cref="Primes.EnhancedMRProbablePrimeTest">Enhanced Miller-Rabin Probabilistic Primality Test</see>
	/// </summary>
	public partial class MROutput {
		internal static Primes.MROutput ProbablyPrime() {
			return new Primes.MROutput(false, null);
		}

		internal static Primes.MROutput ProvablyCompositeWithFactor(BigInteger factor) {
			return new Primes.MROutput(true, factor);
		}

		internal static Primes.MROutput ProvablyCompositeNotPrimePower() {
			return new Primes.MROutput(true, null);
		}

		internal bool provablyComposite;

		internal BigInteger factor;

		internal MROutput(bool provablyComposite, BigInteger factor) {
			this.provablyComposite = provablyComposite;
			this.factor = factor;
		}

		public virtual BigInteger Factor {
			get {
				return factor;
			}
		}

		public virtual bool IsProvablyComposite {
			get {
				return provablyComposite;
			}
		}

		public virtual bool IsNotPrimePower {
			get {
				return provablyComposite && factor == null;
			}
		}
	}

	/// <summary>
	/// Used to return the output from the
	/// <see cref="Primes.GenerateSTRandomPrime">Shawe-Taylor Random_Prime Routine</see>
	/// </summary>
	public partial class STOutput {
		internal BigInteger prime;

		internal byte[] primeSeed;

		internal int primeGenCounter;

		internal STOutput(BigInteger prime, byte[] primeSeed, int primeGenCounter) {
			this.prime = prime;
			this.primeSeed = primeSeed;
			this.primeGenCounter = primeGenCounter;
		}

		public virtual BigInteger Prime {
			get {
				return prime;
			}
		}

		public virtual byte[] PrimeSeed {
			get {
				return primeSeed;
			}
		}

		public virtual int PrimeGenCounter {
			get {
				return primeGenCounter;
			}
		}
	}

	/// <summary>
	/// FIPS 186-4 C.6 Shawe-Taylor Random_Prime Routine
	///
	/// Construct a provable prime number using a hash function.
	/// </summary>
	/// <param name="hash">the <see cref="IDigest"/> instance to use (as "Hash()"). Cannot be null.</param>
	/// <param name="length">the length (in bits) of the prime to be generated. Must be at least 2.</param>
	/// <param name="inputSeed">
	/// the seed to be used for the generation of the requested prime. Cannot be null or
	///            empty.
	/// </param>
	/// <returns>an <see cref="Primes.STOutput"/> instance containing the requested prime.</returns>
	public static Primes.STOutput GenerateSTRandomPrime(IDigest hash, int length, byte[] inputSeed) {
		if (hash == null) {
			throw new System.ArgumentException("'hash' cannot be null");
		}
		if (length < 2) {
			throw new System.ArgumentException("'length' must be >= 2");
		}
		if (inputSeed == null || inputSeed.Length == 0) {
			throw new System.ArgumentException("'inputSeed' cannot be null or empty");
		}
		return ImplSTRandomPrime(hash, length, Arrays.Clone(inputSeed));
	}

	/// <summary>
	/// FIPS 186-4 C.3.2 Enhanced Miller-Rabin Probabilistic Primality Test
	///
	/// Run several iterations of the Miller-Rabin algorithm with randomly-chosen bases. This is an
	/// alternative to <see cref="Primes.IsMRProbablePrime"/> that provides more
	/// information about a composite candidate, which may be useful when generating or validating
	/// RSA moduli.
	/// </summary>
	/// <param name="candidate">the <c>BigInteger</c> instance to test for primality.</param>
	/// <param name="random">the source of randomness to use to choose bases.</param>
	/// <param name="iterations">the number of randomly-chosen bases to perform the test for.</param>
	/// <returns>an <see cref="Primes.MROutput"/> instance that can be further queried for details.</returns>
	public static Primes.MROutput EnhancedMRProbablePrimeTest(BigInteger candidate, SecureRandom random, int iterations) {
		CheckCandidate(candidate, "candidate");
		if (random == null) {
			throw new System.ArgumentException("'random' cannot be null");
		}
		if (iterations < 1) {
			throw new System.ArgumentException("'iterations' must be > 0");
		}
		if (candidate.BitLength() == 2) {
			return Primes.MROutput.ProbablyPrime();
		}
		if (!candidate.TestBit(0)) {
			return Primes.MROutput.ProvablyCompositeWithFactor(TWO);
		}
		BigInteger w = candidate;
		BigInteger wSubOne = candidate.Subtract(ONE);
		BigInteger wSubTwo = candidate.Subtract(TWO);
		int a = wSubOne.LowestSetBit;
		BigInteger m = wSubOne.ShiftRight(a);
		for (int i = 0; i < iterations; ++i) {
			BigInteger b = BigIntegers.CreateRandomInRange(TWO, wSubTwo, random);
			BigInteger g = b.Gcd(w);
			if (g.CompareTo(ONE) > 0) {
				return Primes.MROutput.ProvablyCompositeWithFactor(g);
			}
			BigInteger z = b.ModPow(m, w);
			if (z.Equals(ONE) || z.Equals(wSubOne)) {
				continue;
			}
			bool primeToBase = false;
			BigInteger x = z;
			for (int j = 1; j < a; ++j) {
				z = z.ModPow(TWO, w);
				if (z.Equals(wSubOne)) {
					primeToBase = true;
					break;
				}
				if (z.Equals(ONE)) {
					break;
				}
				x = z;
			}
			if (!primeToBase) {
				if (!z.Equals(ONE)) {
					x = z;
					z = z.ModPow(TWO, w);
					if (!z.Equals(ONE)) {
						x = z;
					}
				}
				g = x.Subtract(ONE).Gcd(w);
				if (g.CompareTo(ONE) > 0) {
					return Primes.MROutput.ProvablyCompositeWithFactor(g);
				}
				return Primes.MROutput.ProvablyCompositeNotPrimePower();
			}
		}
		return Primes.MROutput.ProbablyPrime();
	}

	/// <summary>A fast check for small divisors, up to some implementation-specific limit.</summary>
	/// <param name="candidate">the <c>BigInteger</c> instance to test for division by small factors.</param>
	/// <returns>
	/// <c>true</c> if the candidate is found to have any small factors,
	///         <c>false</c> otherwise.
	/// </returns>
	public static bool HasAnySmallFactors(BigInteger candidate) {
		CheckCandidate(candidate, "candidate");
		return ImplHasAnySmallFactors(candidate);
	}

	/// <summary>
	/// FIPS 186-4 C.3.1 Miller-Rabin Probabilistic Primality Test
	///
	/// Run several iterations of the Miller-Rabin algorithm with randomly-chosen bases.
	/// </summary>
	/// <param name="candidate">the <c>BigInteger</c> instance to test for primality.</param>
	/// <param name="random">the source of randomness to use to choose bases.</param>
	/// <param name="iterations">the number of randomly-chosen bases to perform the test for.</param>
	/// <returns>
	/// <c>false</c> if any witness to compositeness is found amongst the chosen bases
	///         (so <c>candidate</c> is definitely NOT prime), or else <c>true</c>
	///         (indicating primality with some probability dependent on the number of iterations
	///         that were performed).
	/// </returns>
	public static bool IsMRProbablePrime(BigInteger candidate, SecureRandom random, int iterations) {
		CheckCandidate(candidate, "candidate");
		if (random == null) {
			throw new System.ArgumentException("'random' cannot be null");
		}
		if (iterations < 1) {
			throw new System.ArgumentException("'iterations' must be > 0");
		}
		if (candidate.BitLength() == 2) {
			return true;
		}
		if (!candidate.TestBit(0)) {
			return false;
		}
		BigInteger w = candidate;
		BigInteger wSubOne = candidate.Subtract(ONE);
		BigInteger wSubTwo = candidate.Subtract(TWO);
		int a = wSubOne.LowestSetBit;
		BigInteger m = wSubOne.ShiftRight(a);
		for (int i = 0; i < iterations; ++i) {
			BigInteger b = BigIntegers.CreateRandomInRange(TWO, wSubTwo, random);
			if (!ImplMRProbablePrimeToBase(w, wSubOne, m, a, b)) {
				return false;
			}
		}
		return true;
	}

	/// <summary>
	/// FIPS 186-4 C.3.1 Miller-Rabin Probabilistic Primality Test (to a fixed base).
	///
	/// Run a single iteration of the Miller-Rabin algorithm against the specified base.
	/// </summary>
	/// <param name="candidate">the <c>BigInteger</c> instance to test for primality.</param>
	/// <param name="base">the base value to use for this iteration.</param>
	/// <returns>
	/// <c>false</c> if the specified base is a witness to compositeness (so
	///         <c>candidate</c> is definitely NOT prime), or else <c>true</c>.
	/// </returns>
	public static bool IsMRProbablePrimeToBase(BigInteger candidate, BigInteger @base) {
		CheckCandidate(candidate, "candidate");
		CheckCandidate(@base, "base");
		if (@base.CompareTo(candidate.Subtract(ONE)) >= 0) {
			throw new System.ArgumentException("'base' must be < ('candidate' - 1)");
		}
		if (candidate.BitLength() == 2) {
			return true;
		}
		BigInteger w = candidate;
		BigInteger wSubOne = candidate.Subtract(ONE);
		int a = wSubOne.LowestSetBit;
		BigInteger m = wSubOne.ShiftRight(a);
		return ImplMRProbablePrimeToBase(w, wSubOne, m, a, @base);
	}

	private static void CheckCandidate(BigInteger n, string name) {
		if (n == null || n.Signum() < 1 || n.BitLength() < 2) {
			throw new System.ArgumentException("'" + name + "' must be non-null and >= 2");
		}
	}

	private static bool ImplHasAnySmallFactors(BigInteger x) {
		/*
		 * Bundle trial divisors into ~32-bit moduli then use fast tests on the ~32-bit remainders.
		 */
		int m = 2 * 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23;
		int r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 2) == 0 || (r % 3) == 0 || (r % 5) == 0 || (r % 7) == 0 || (r % 11) == 0 || (r % 13) == 0 || (r % 17) == 0 || (r % 19) == 0 || (r % 23) == 0) {
			return true;
		}
		m = 29 * 31 * 37 * 41 * 43;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 29) == 0 || (r % 31) == 0 || (r % 37) == 0 || (r % 41) == 0 || (r % 43) == 0) {
			return true;
		}
		m = 47 * 53 * 59 * 61 * 67;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 47) == 0 || (r % 53) == 0 || (r % 59) == 0 || (r % 61) == 0 || (r % 67) == 0) {
			return true;
		}
		m = 71 * 73 * 79 * 83;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 71) == 0 || (r % 73) == 0 || (r % 79) == 0 || (r % 83) == 0) {
			return true;
		}
		m = 89 * 97 * 101 * 103;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 89) == 0 || (r % 97) == 0 || (r % 101) == 0 || (r % 103) == 0) {
			return true;
		}
		m = 107 * 109 * 113 * 127;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 107) == 0 || (r % 109) == 0 || (r % 113) == 0 || (r % 127) == 0) {
			return true;
		}
		m = 131 * 137 * 139 * 149;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 131) == 0 || (r % 137) == 0 || (r % 139) == 0 || (r % 149) == 0) {
			return true;
		}
		m = 151 * 157 * 163 * 167;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 151) == 0 || (r % 157) == 0 || (r % 163) == 0 || (r % 167) == 0) {
			return true;
		}
		m = 173 * 179 * 181 * 191;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 173) == 0 || (r % 179) == 0 || (r % 181) == 0 || (r % 191) == 0) {
			return true;
		}
		m = 193 * 197 * 199 * 211;
		r = x.Mod(BigInteger.ValueOf(m)).IntValue();
		if ((r % 193) == 0 || (r % 197) == 0 || (r % 199) == 0 || (r % 211) == 0) {
			return true;
		}
		/*
		 * NOTE: Unit tests depend on SMALL_FACTOR_LIMIT matching the
		 * highest small factor tested here.
		 */
		return false;
	}

	private static bool ImplMRProbablePrimeToBase(BigInteger w, BigInteger wSubOne, BigInteger m, int a, BigInteger b) {
		BigInteger z = b.ModPow(m, w);
		if (z.Equals(ONE) || z.Equals(wSubOne)) {
			return true;
		}
		bool result = false;
		for (int j = 1; j < a; ++j) {
			z = z.ModPow(TWO, w);
			if (z.Equals(wSubOne)) {
				result = true;
				break;
			}
			if (z.Equals(ONE)) {
				return false;
			}
		}
		return result;
	}

	private static Primes.STOutput ImplSTRandomPrime(IDigest d, int length, byte[] primeSeed) {
		int dLen = d.GetDigestSize();
		if (length < 33) {
			int primeGenCounter = 0;
			byte[] c0 = new byte[dLen];
			byte[] c1 = new byte[dLen];
			for (; ; ) {
				Hash(d, primeSeed, c0, 0);
				Inc(primeSeed, 1);
				Hash(d, primeSeed, c1, 0);
				Inc(primeSeed, 1);
				int c = Extract32(c0) ^ Extract32(c1);
				c &= (-1 >>> (32 - length));
				c |= (1 << (length - 1)) | 1;
				++primeGenCounter;
				long c64 = c & 0xFFFFFFFFL;
				if (IsPrime32(c64)) {
					return new Primes.STOutput(BigInteger.ValueOf(c64), primeSeed, primeGenCounter);
				}
				if (primeGenCounter > (4 * length)) {
					throw new System.InvalidOperationException("Too many iterations in Shawe-Taylor Random_Prime Routine");
				}
			}
		}
		Primes.STOutput rec = ImplSTRandomPrime(d, (length + 3) / 2, primeSeed);
		BigInteger c0_1 = rec.Prime;
		primeSeed = rec.PrimeSeed;
		int primeGenCounter_1 = rec.PrimeGenCounter;
		int outlen = 8 * dLen;
		int iterations = (length - 1) / outlen;
		int oldCounter = primeGenCounter_1;
		BigInteger x = HashGen(d, primeSeed, iterations + 1);
		x = x.Mod(ONE.ShiftLeft(length - 1)).SetBit(length - 1);
		BigInteger c0x2 = c0_1.ShiftLeft(1);
		BigInteger tx2 = x.Subtract(ONE).Divide(c0x2).Add(ONE).ShiftLeft(1);
		int dt = 0;
		BigInteger c_1 = tx2.Multiply(c0_1).Add(ONE);
		/*
		 * TODO Since the candidate primes are generated by constant steps ('c0x2'), sieving could
		 * be used here in place of the 'hasAnySmallFactors' approach.
		 */
		for (; ; ) {
			if (c_1.BitLength() > length) {
				tx2 = ONE.ShiftLeft(length - 1).Subtract(ONE).Divide(c0x2).Add(ONE).ShiftLeft(1);
				c_1 = tx2.Multiply(c0_1).Add(ONE);
			}
			++primeGenCounter_1;
			/*
			 * This is an optimization of the original algorithm, using trial division to screen out
			 * many non-primes quickly.
			 *
			 * NOTE: 'primeSeed' is still incremented as if we performed the full check!
			 */
			if (!ImplHasAnySmallFactors(c_1)) {
				BigInteger a = HashGen(d, primeSeed, iterations + 1);
				a = a.Mod(c_1.Subtract(THREE)).Add(TWO);
				tx2 = tx2.Add(BigInteger.ValueOf(dt));
				dt = 0;
				BigInteger z = a.ModPow(tx2, c_1);
				if (c_1.Gcd(z.Subtract(ONE)).Equals(ONE) && z.ModPow(c0_1, c_1).Equals(ONE)) {
					return new Primes.STOutput(c_1, primeSeed, primeGenCounter_1);
				}
			}
			else {
				Inc(primeSeed, iterations + 1);
			}
			if (primeGenCounter_1 >= ((4 * length) + oldCounter)) {
				throw new System.InvalidOperationException("Too many iterations in Shawe-Taylor Random_Prime Routine");
			}
			dt += 2;
			c_1 = c_1.Add(c0x2);
		}
	}

	private static int Extract32(byte[] bs) {
		int result = 0;
		int count = JavaMath.Min(4, bs.Length);
		for (int i = 0; i < count; ++i) {
			int b = bs[bs.Length - (i + 1)] & 0xFF;
			result |= (b << (8 * i));
		}
		return result;
	}

	private static void Hash(IDigest d, byte[] input, byte[] output, int outPos) {
		d.BlockUpdate(input, 0, input.Length);
		d.DoFinal(output, outPos);
	}

	private static BigInteger HashGen(IDigest d, byte[] seed, int count) {
		int dLen = d.GetDigestSize();
		int pos = count * dLen;
		byte[] buf = new byte[pos];
		for (int i = 0; i < count; ++i) {
			pos -= dLen;
			Hash(d, seed, buf, pos);
			Inc(seed, 1);
		}
		return new BigInteger(1, buf);
	}

	private static void Inc(byte[] seed, int c) {
		int pos = seed.Length;
		while (c > 0 && --pos >= 0) {
			c += (seed[pos] & 0xFF);
			seed[pos] = (byte)c;
			c >>>= 8;
		}
	}

	private static bool IsPrime32(long x) {
		if (x >>> 32 != 0L) {
			throw new System.ArgumentException("Size limit exceeded");
		}
		/*
		 * Use wheel factorization with 2, 3, 5 to select trial divisors.
		 */
		if (x <= 5L) {
			return x == 2L || x == 3L || x == 5L;
		}
		if ((x & 1L) == 0L || (x % 3L) == 0L || (x % 5L) == 0L) {
			return false;
		}
		long[] ds = new long[] { 1L, 7L, 11L, 13L, 17L, 19L, 23L, 29L };
		long @base = 0L;
		for (int pos = 1; ; pos = 0) {
			/*
			 * Trial division by wheel-selected divisors
			 */
			while (pos < ds.Length) {
				long d = @base + ds[pos];
				if (x % d == 0L) {
					return x < 30L;
				}
				++pos;
			}
			@base += 30L;
			if (@base * @base >= x) {
				return true;
			}
		}
	}
}
