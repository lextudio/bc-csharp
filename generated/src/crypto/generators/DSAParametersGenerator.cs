namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DigestFactory = Org.BouncyCastle.Crypto.Utilities.DigestFactory;
using DsaParameterGenerationParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameterGenerationParameters;
using DsaParameters = Org.BouncyCastle.Crypto.Parameters.DsaParameters;
using DsaValidationParameters = Org.BouncyCastle.Crypto.Parameters.DsaValidationParameters;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha1Digest = Org.BouncyCastle.Crypto.Digests.Sha1Digest;

/// <summary>Generate suitable parameters for DSA, in line with FIPS 186-2, or FIPS 186-3.</summary>
public partial class DsaParametersGenerator {
	private static readonly BigInteger ZERO = BigInteger.ValueOf(0);

	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private static readonly BigInteger TWO = BigInteger.ValueOf(2);

	private IDigest digest;

	private int L;

	private int N;

	private int certainty;

	private int iterations;

	private SecureRandom random;

	private bool use186_3;

	private int usageIndex;

	public DsaParametersGenerator() : this(DigestFactory.CreateSHA1()) {
	}

	public DsaParametersGenerator(IDigest digest) {
		this.digest = digest;
	}

	/// <summary>initialise the key generator.</summary>
	/// <param name="size">size of the key (range 2^512 -&gt; 2^1024 - 64 bit increments)</param>
	/// <param name="certainty">measure of robustness of prime (for FIPS 186-2 compliance this should be at least 80).</param>
	/// <param name="random">random byte source.</param>
	public virtual void Init(int size, int certainty, SecureRandom random) {
		if (size < 512 || size > 1024 || size % 64 != 0) {
			throw new System.ArgumentException("size must be from 512 - 1024 and a multiple of 64", "size");
		}
		this.L = size;
		this.N = GetDefaultN(size);
		this.certainty = certainty;
		this.iterations = JavaMath.Max(GetMinimumIterations(L), (certainty + 1) / 2);
		this.random = random;
		this.use186_3 = false;
		this.usageIndex = -1;
	}

	/// <summary>Initialise the key generator for DSA 2.</summary>
	/// <param name="params">DSA 2 key generation parameters.</param>
	/// <remarks>Use this init method if you need to generate parameters for DSA 2 keys.</remarks>
	public virtual void Init(DsaParameterGenerationParameters @params) {
		int L = @params.L;
		int N = @params.N;
		if ((L < 1024 || L > 3072) || L % 1024 != 0) {
			throw new System.ArgumentException("L values must be between 1024 and 3072 and a multiple of 1024");
		}
		else if (L == 1024 && N != 160) {
			throw new System.ArgumentException("N must be 160 for L = 1024");
		}
		else if (L == 2048 && (N != 224 && N != 256)) {
			throw new System.ArgumentException("N must be 224 or 256 for L = 2048");
		}
		else if (L == 3072 && N != 256) {
			throw new System.ArgumentException("N must be 256 for L = 3072");
		}
		if (digest.GetDigestSize() * 8 < N) {
			throw new System.InvalidOperationException("Digest output size too small for value of N");
		}
		this.L = L;
		this.N = N;
		this.certainty = @params.Certainty;
		this.iterations = JavaMath.Max(GetMinimumIterations(L), (certainty + 1) / 2);
		this.random = @params.Random;
		this.use186_3 = true;
		this.usageIndex = @params.UsageIndex;
	}

	/// <summary>
	/// which generates the p and g values from the given parameters,
	/// returning the DSAParameters object.
	/// </summary>
	/// <returns>a generated DSA parameters object.</returns>
	/// <remarks>Note: can take a while...</remarks>
	public virtual DsaParameters GenerateParameters() {
		return (use186_3) ? GenerateParameters_FIPS186_3() : GenerateParameters_FIPS186_2();
	}

	private DsaParameters GenerateParameters_FIPS186_2() {
		byte[] seed = new byte[20];
		byte[] part1 = new byte[20];
		byte[] part2 = new byte[20];
		byte[] u = new byte[20];
		int n = (L - 1) / 160;
		byte[] w = new byte[L / 8];
		if (!(digest is Sha1Digest)) {
			throw new System.InvalidOperationException("can only use SHA-1 for generating FIPS 186-2 parameters");
		}
		for (; ; ) {
			random.NextBytes(seed);
			Hash(digest, seed, part1, 0);
			JavaSystem.Arraycopy(seed, 0, part2, 0, seed.Length);
			Inc(part2);
			Hash(digest, part2, part2, 0);
			for (int i = 0; i != u.Length; i++) {
				u[i] = (byte)((sbyte)part1[i] ^ (sbyte)part2[i]);
			}
			u[0] |= unchecked((byte)(0x80));
			u[19] |= unchecked((byte)(0x01));
			BigInteger q = new BigInteger(1, u);
			if (!IsProbablePrime(q)) {
				continue;
			}
			byte[] offset = Arrays.Clone(seed);
			Inc(offset);
			for (int counter = 0; counter < 4096; ++counter) {
				{
					for (int k = 1; k <= n; k++) {
						Inc(offset);
						Hash(digest, offset, w, w.Length - k * part1.Length);
					}
					int remaining = w.Length - (n * part1.Length);
					Inc(offset);
					Hash(digest, offset, part1, 0);
					JavaSystem.Arraycopy(part1, part1.Length - remaining, w, 0, remaining);
					w[0] |= unchecked((byte)(0x80));
				}
				BigInteger x = new BigInteger(1, w);
				BigInteger c = x.Mod(q.ShiftLeft(1));
				BigInteger p = x.Subtract(c.Subtract(ONE));
				if (p.BitLength() != L) {
					continue;
				}
				if (IsProbablePrime(p)) {
					BigInteger g = CalculateGenerator_FIPS186_2(p, q, random);
					return new DsaParameters(p, q, g, new DsaValidationParameters(seed, counter));
				}
			}
		}
	}

	private static BigInteger CalculateGenerator_FIPS186_2(BigInteger p, BigInteger q, SecureRandom r) {
		BigInteger e = p.Subtract(ONE).Divide(q);
		BigInteger pSub2 = p.Subtract(TWO);
		for (; ; ) {
			BigInteger h = BigIntegers.CreateRandomInRange(TWO, pSub2, r);
			BigInteger g = h.ModPow(e, p);
			if (g.BitLength() > 1) {
				return g;
			}
		}
	}

	/// <summary>
	/// generate suitable parameters for DSA, in line with
	/// FIPS 186-3 A.1 Generation of the FFC Primes p and q.
	/// </summary>
	private DsaParameters GenerateParameters_FIPS186_3() {
		// A.1.1.2 Generation of the Probable Primes p and q Using an Approved Hash Function
		// FIXME This should be configurable (digest size in bits must be >= N)
		IDigest d = digest;
		int outlen = d.GetDigestSize() * 8;
		// 1. Check that the (L, N) pair is in the list of acceptable (L, N pairs) (see Section 4.2). If
		//    the pair is not in the list, then return INVALID.
		// Note: checked at initialisation
		// 2. If (seedlen < N), then return INVALID.
		// FIXME This should be configurable (must be >= N)
		int seedlen = N;
		byte[] seed = new byte[seedlen / 8];
		// 3. n = ceiling(L / outlen) - 1.
		int n = (L - 1) / outlen;
		// 4. b = L - 1 - (n * outlen).
		int b = (L - 1) % outlen;
		byte[] w = new byte[L / 8];
		byte[] output = new byte[d.GetDigestSize()];
		for (; ; ) {
			// 5. Get an arbitrary sequence of seedlen bits as the domain_parameter_seed.
			random.NextBytes(seed);
			// 6. U = Hash (domain_parameter_seed) mod 2^(N–1).
			Hash(d, seed, output, 0);
			BigInteger U = (new BigInteger(1, output)).Mod(ONE.ShiftLeft(N - 1));
			// 7. q = 2^(N–1) + U + 1 – ( U mod 2).
			BigInteger q = U.SetBit(0).SetBit(N - 1);
			// 8. Test whether or not q is prime as specified in Appendix C.3.
			if (!IsProbablePrime(q)) {
				// 9. If q is not a prime, then go to step 5.
				continue;
			}
			// 10. offset = 1.
			// Note: 'offset' value managed incrementally
			byte[] offset = Arrays.Clone(seed);
			// 11. For counter = 0 to (4L – 1) do
			int counterLimit = 4 * L;
			for (int counter = 0; counter < counterLimit; ++counter) {
				// 11.1 For j = 0 to n do
				//      Vj = Hash ((domain_parameter_seed + offset + j) mod 2^seedlen).
				// 11.2 W = V0 + (V1 ∗ 2^outlen) + ... + (V^(n–1) ∗ 2^((n–1) ∗ outlen)) + ((Vn mod 2^b) ∗ 2^(n ∗ outlen)).
				{
					for (int j = 1; j <= n; ++j) {
						Inc(offset);
						Hash(d, offset, w, w.Length - j * output.Length);
					}
					int remaining = w.Length - (n * output.Length);
					Inc(offset);
					Hash(d, offset, output, 0);
					JavaSystem.Arraycopy(output, output.Length - remaining, w, 0, remaining);
					// 11.3 X = W + 2^(L–1). Comment: 0 ≤ W < 2^(L–1); hence, 2^(L–1) ≤ X < 2^L.
					w[0] |= unchecked((byte)(0x80));
				}
				BigInteger X = new BigInteger(1, w);
				// 11.4 c = X mod 2q.
				BigInteger c = X.Mod(q.ShiftLeft(1));
				// 11.5 p = X - (c - 1). Comment: p ≡ 1 (mod 2q).
				BigInteger p = X.Subtract(c.Subtract(ONE));
				// 11.6 If (p < 2^(L-1)), then go to step 11.9
				if (p.BitLength() != L) {
					continue;
				}
				// 11.7 Test whether or not p is prime as specified in Appendix C.3.
				if (IsProbablePrime(p)) {
					// 11.8 If p is determined to be prime, then return VALID and the values of p, q and
					//      (optionally) the values of domain_parameter_seed and counter.
					if (usageIndex >= 0) {
						BigInteger g = CalculateGenerator_FIPS186_3_Verifiable(d, p, q, seed, usageIndex);
						if (g != null) {
							return new DsaParameters(p, q, g, new DsaValidationParameters(seed, counter, usageIndex));
						}
					}
					BigInteger g_1 = CalculateGenerator_FIPS186_3_Unverifiable(p, q, random);
					return new DsaParameters(p, q, g_1, new DsaValidationParameters(seed, counter));
				}
				// 11.9 offset = offset + n + 1.      Comment: Increment offset; then, as part of
				//                                    the loop in step 11, increment counter; if
				//                                    counter < 4L, repeat steps 11.1 through 11.8.
				// Note: 'offset' value already incremented in inner loop
			}
			// 12. Go to step 5.
		}
	}

	private bool IsProbablePrime(BigInteger x) {
		/*
		 * TODO Use Primes class for FIPS 186-4 C.3 primality checking - but it breaks existing
		 * tests using FixedSecureRandom
		 */
		//        return !Primes.hasAnySmallFactors(x) && Primes.isMRProbablePrime(x, random, iterations);
		return x.IsProbablePrime(certainty);
	}

	private static BigInteger CalculateGenerator_FIPS186_3_Unverifiable(BigInteger p, BigInteger q, SecureRandom r) {
		return CalculateGenerator_FIPS186_2(p, q, r);
	}

	private static BigInteger CalculateGenerator_FIPS186_3_Verifiable(IDigest d, BigInteger p, BigInteger q, byte[] seed, int index) {
		// A.2.3 Verifiable Canonical Generation of the Generator g
		BigInteger e = p.Subtract(ONE).Divide(q);
		byte[] ggen = Hex.DecodeStrict("6767656E");
		// 7. U = domain_parameter_seed || "ggen" || index || count.
		byte[] U = new byte[seed.Length + ggen.Length + 1 + 2];
		JavaSystem.Arraycopy(seed, 0, U, 0, seed.Length);
		JavaSystem.Arraycopy(ggen, 0, U, seed.Length, ggen.Length);
		U[U.Length - 3] = (byte)index;
		byte[] w = new byte[d.GetDigestSize()];
		for (int count = 1; count < (1 << 16); ++count) {
			Inc(U);
			Hash(d, U, w, 0);
			BigInteger W = new BigInteger(1, w);
			BigInteger g = W.ModPow(e, p);
			if (g.CompareTo(TWO) >= 0) {
				return g;
			}
		}
		return null;
	}

	private static void Hash(IDigest d, byte[] input, byte[] output, int outputPos) {
		d.BlockUpdate(input, 0, input.Length);
		d.DoFinal(output, outputPos);
	}

	private static int GetDefaultN(int L) {
		return L > 1024 ? 256 : 160;
	}

	private static int GetMinimumIterations(int L) {
		// Values based on FIPS 186-4 C.3 Table C.1
		return L <= 1024 ? 40 : (48 + 8 * ((L - 1) / 1024));
	}

	private static void Inc(byte[] buf) {
		for (int i = buf.Length - 1; i >= 0; --i) {
			byte b = (byte)(((sbyte)buf[i] + 1) & 0xff);
			buf[i] = b;
			if (b != 0) {
				break;
			}
		}
	}
}
