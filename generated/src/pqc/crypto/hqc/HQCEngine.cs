namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;

/// <summary>HQC-PKE and HQC-KEM of the HQC specification of 2026-10-12 (Sections 3.6 and 3.7).</summary>
/// <remarks>
/// The decapsulation key dkKEM is the 32-byte seedKEM alone. Everything decapsulation needs is
/// re-derived from it - ctxKEM = XOF.Init(seedKEM || k), seedPKE = GetBytes(32), sigma = GetBytes(k),
/// (ekPKE, dkPKE) = HQC-PKE.Keygen(seedPKE) - and that derivation costs a key generation, so
/// <c>expandSecretKey</c> performs it once into the "expanded key" ekPKE || seedPKE.dk || sigma,
/// which <see cref="HqcPrivateKeyParameters"/> caches and <c>decaps</c> consumes. The reference
/// implementation absorbs seedKEM followed by k as a single byte when it initialises ctxKEM, so a
/// seed reused across parameter sets yields unrelated keys; the specification text writes
/// XOF.Init(seedKEM) without the byte, and the known-answer tests follow the code.
/// </remarks>
internal partial class HqcEngine {
	internal const int SharedSecretBytes = 32;

	internal const int SeedBytes = 32;

	private const int SaltBytes = 16;

	private readonly int m_n;

	private readonly int m_n1;

	private readonly int m_k;

	private readonly int m_delta;

	private readonly int m_w;

	private readonly int m_wr;

	private readonly int m_fft;

	private readonly int m_mulParam;

	private readonly int N_BYTE;

	private readonly int N1N2_BYTE_64;

	private readonly int N1N2_BYTE;

	private readonly int[] m_generatorPoly;

	private readonly int m_nMu;

	private readonly int m_pkSize;

	private readonly GF2x m_gf2x;

	private readonly int m_rejectionThreshold;

	private readonly int m_cipherTextBytes;

	internal HqcEngine(int n, int n1, int n2, int k, int delta, int w, int wr, int fft, int nMu, int pkSize, int[] generatorPoly) {
		this.m_n = n;
		this.m_k = k;
		this.m_delta = delta;
		this.m_w = w;
		this.m_wr = wr;
		this.m_n1 = n1;
		this.m_generatorPoly = generatorPoly;
		this.m_fft = fft;
		this.m_nMu = nMu;
		this.m_pkSize = pkSize;
		this.m_mulParam = n2 >> 7;
		this.N_BYTE = Utils.GetByteSizeFromBitSize(n);
		this.N1N2_BYTE_64 = Utils.GetByte64SizeFromBitSize(n1 * n2);
		this.N1N2_BYTE = Utils.GetByteSizeFromBitSize(n1 * n2);
		this.m_gf2x = new GF2x(n);
		this.m_rejectionThreshold = ((1 << 24) / n) * n;
		this.m_cipherTextBytes = N_BYTE + N1N2_BYTE + 16;
	}

	internal virtual int CipherTextBytes {
		get {
			return m_cipherTextBytes;
		}
	}

	/// <summary>Size of the expanded decapsulation key ekPKE || seedPKE.dk || sigma.</summary>
	internal virtual int ExpandedKeyBytes {
		get {
			return m_pkSize + SeedBytes + m_k;
		}
	}

	/// <summary>HQC-KEM.Keygen: sample seedKEM, which is the decapsulation key, and expand it.</summary>
	/// <param name="pk">output ekKEM = ekPKE = (seedPKE.ek || s)</param>
	/// <param name="seedKem">output dkKEM = seedKEM</param>
	/// <returns>the expanded key ekPKE || seedPKE.dk || sigma, for <c>decaps</c></returns>
	internal virtual byte[] GenKeyPair(byte[] pk, byte[] seedKem, SecureRandom secureRandom) {
		secureRandom.NextBytes(seedKem);
		byte[] expanded = ExpandSecretKey(seedKem);
		JavaSystem.Arraycopy(expanded, 0, pk, 0, m_pkSize);
		return expanded;
	}

	/// <summary>
	/// Derive from dkKEM = seedKEM everything HQC-KEM.Decaps needs: seedPKE and sigma from
	/// ctxKEM = XOF.Init(seedKEM || k), then (ekPKE, dkPKE) = HQC-PKE.Keygen(seedPKE) with
	/// dkPKE = seedPKE.dk, (seedPKE.dk, seedPKE.ek) = I(seedPKE), y then x sampled from
	/// XOF(seedPKE.dk) by SampleFixedWeightVect$, h from XOF(seedPKE.ek) and s = x + h.y.
	/// </summary>
	/// <param name="seedKem">the 32-byte seedKEM</param>
	/// <returns>ekPKE || seedPKE.dk || sigma</returns>
	internal virtual byte[] ExpandSecretKey(byte[] seedKem) {
		byte[] expanded = new byte[ExpandedKeyBytes];
		byte[] seedPke = new byte[SeedBytes];
		byte[] keypairSeed = new byte[SeedBytes << 1];
		long[] y = m_gf2x.Create();
		long[] h = m_gf2x.Create();
		// becomes s
		Shake256RandomGenerator ctxKem = new Shake256RandomGenerator(seedKem, 0, SeedBytes, (byte)m_k);
		ctxKem.NextBytes(seedPke);
		ctxKem.NextBytes(expanded, m_pkSize + SeedBytes, m_k);
		// sigma
		HashHI(keypairSeed, 512, seedPke, SeedBytes, unchecked((byte)(2)));
		// (seedPKE.dk, seedPKE.ek) = I(seedPKE)
		ctxKem.Init(keypairSeed, 0, SeedBytes);
		// XOF(seedPKE.dk)
		int[] ySupport = SampleSupport1(ctxKem, m_w);
		int[] xSupport = SampleSupport1(ctxKem, m_w);
		WriteSupportToVector(y, ySupport, m_w);
		ctxKem.Init(keypairSeed, SeedBytes, SeedBytes);
		// XOF(seedPKE.ek)
		m_gf2x.Random(ctxKem, h);
		m_gf2x.Mul(h, y, h);
		// s = h.y
		AddSupportTo(h, xSupport, m_w);
		// s ^= x
		JavaSystem.Arraycopy(keypairSeed, SeedBytes, expanded, 0, SeedBytes);
		// ekPKE = seedPKE.ek || s
		Utils.FromLongArrayToByteArray(expanded, SeedBytes, m_pkSize - SeedBytes, h);
		JavaSystem.Arraycopy(keypairSeed, 0, expanded, m_pkSize, SeedBytes);
		// dkPKE = seedPKE.dk
		Arrays.Clear(seedPke);
		Arrays.Clear(keypairSeed);
		Arrays.Clear(ySupport);
		Arrays.Clear(xSupport);
		m_gf2x.Clear(y);
		m_gf2x.Clear(h);
		return expanded;
	}

	/// <summary>HQC Encapsulation - Input: pk, seed - Output: c = (u,v,d), K</summary>
	/// <param name="u">u</param>
	/// <param name="v">v</param>
	/// <param name="kTheta">session key</param>
	/// <param name="pk">public key</param>
	internal virtual void Encaps(byte[] u, byte[] v, byte[] kTheta, byte[] pk, byte[] salt, SecureRandom secureRandom) {
		// 1. Randomly generate m
		byte[] m = new byte[m_k];
		byte[] hashEkKem = new byte[SeedBytes];
		long[] u64 = m_gf2x.Create();
		long[] v64 = new long[N1N2_BYTE_64];
		secureRandom.NextBytes(m);
		secureRandom.NextBytes(salt);
		HashHI(hashEkKem, 256, pk, pk.Length, unchecked((byte)(1)));
		HashGJ(kTheta, 512, hashEkKem, m, 0, m.Length, salt, 0, SaltBytes, unchecked((byte)(0)));
		PkeEncrypt(u64, v64, pk, m, kTheta, SeedBytes);
		Utils.FromLongArrayToByteArray(u, 0, u.Length, u64);
		Utils.FromLongArrayToByteArray(v, 0, v.Length, v64);
		m_gf2x.Clear(u64);
		Arrays.Clear(v64);
		Arrays.Clear(m);
		Arrays.Clear(hashEkKem);
	}

	/// <summary>HQC Decapsulation - Input: ct, expanded sk - Output: ss</summary>
	/// <param name="ss">session key</param>
	/// <param name="ct">ciphertext</param>
	/// <param name="sk">the expanded decapsulation key ekPKE || seedPKE.dk || sigma from <c>expandSecretKey</c></param>
	/// <returns>0 if decapsulation is successful, -1 otherwise</returns>
	internal virtual int Decaps(byte[] ss, byte[] ct, byte[] sk) {
		// Recompute y from seedPKE.dk; ekPKE and sigma are read from sk in place
		long[] u64 = m_gf2x.Create();
		long[] v64 = new long[N1N2_BYTE_64];
		// ciphertext v: an n1*n2-bit codeword, not a ring element
		long[] cKemPrimeU64 = m_gf2x.Create();
		// tmpLong
		long[] cKemPrimeV64 = m_gf2x.Create();
		// re-encryption v scratch
		byte[] hashEkKem = new byte[SeedBytes];
		byte[] kThetaPrime = new byte[32 + SeedBytes];
		byte[] mPrime = new byte[m_k];
		byte[] kBar = new byte[32];
		byte[] tmp = new byte[m_n1];
		Shake256RandomGenerator generator = new Shake256RandomGenerator(sk, m_pkSize, SeedBytes);
		int[] ySupport = SampleSupport1(generator, m_w);
		WriteSupportToVector(cKemPrimeV64, ySupport, m_w);
		// cKemPrimeV64 holds dense y for the multiply
		// Extract u, v, d from ciphertext
		Utils.FromByteArrayToLongArray(u64, ct, 0, N_BYTE);
		Utils.FromByteArrayToLongArray(v64, ct, N_BYTE, N1N2_BYTE);
		// cKemPrimeU64 is tmpLong; the secret y goes second, see GF2x.mul
		m_gf2x.Mul(u64, cKemPrimeV64, cKemPrimeU64);
		VectTruncate(cKemPrimeU64);
		Nat.XorTo64(N1N2_BYTE_64, (ulong[])(object)(v64), (ulong[])(object)(cKemPrimeU64));
		// cKemPrimeU64 ^= v over the codeword limbs
		ReedMuller.Decode(tmp, cKemPrimeU64, m_n1, m_mulParam);
		ReedSolomon.Decode(mPrime, tmp, m_n1, m_fft, m_delta, m_k, m_generatorPoly.Length);
		// Compute shared key K_prime and ciphertext cKemPrime
		HashHI(hashEkKem, 256, sk, m_pkSize, unchecked((byte)(1)));
		HashGJ(kThetaPrime, 512, hashEkKem, mPrime, 0, mPrime.Length, ct, N_BYTE + N1N2_BYTE, SaltBytes, unchecked((byte)(0)));
		JavaSystem.Arraycopy(kThetaPrime, 0, ss, 0, 32);
		Arrays.Fill((ulong[])(object)(cKemPrimeV64), unchecked((ulong)(0L)));
		// clear y before reusing cKemPrimeV64 for the re-encryption v
		PkeEncrypt(cKemPrimeU64, cKemPrimeV64, sk, mPrime, kThetaPrime, 32);
		HashGJ(kBar, 256, hashEkKem, sk, m_pkSize + SeedBytes, m_k, ct, 0, ct.Length, unchecked((byte)(3)));
		// u is a full ring element; v is an n1*n2-bit codeword, so compare it over just the codeword
		// limbs (cKemPrimeV64's higher limbs are unused re-encryption scratch).
		int result = (int)(m_gf2x.EqualTo(u64, cKemPrimeU64) & Nat.EqualTo64(N1N2_BYTE_64, v64, cKemPrimeV64));
		// On re-encryption failure the implicit-rejection secret kBar must replace the *entire*
		// shared secret. Bounding this by k would leave ss[k..] holding K' = G(H(pk)||m'||salt),
		// which depends on the decrypted m' - an FO/IND-CCA break for the parameter sets with
		// k < SHARED_SECRET_BYTES (HQC-128: 16, HQC-192: 24).
		for (int i = 0; i < SharedSecretBytes; i++) {
			ss[i] = (byte)((((sbyte)ss[i] & result) ^ ((sbyte)kBar[i] & ~result)) & 0xff);
		}
		m_gf2x.Clear(u64);
		Nat.Zero64(v64.Length, (ulong[])(object)(v64));
		m_gf2x.Clear(cKemPrimeU64);
		m_gf2x.Clear(cKemPrimeV64);
		Arrays.Clear(ySupport);
		Arrays.Clear(hashEkKem);
		Arrays.Clear(kThetaPrime);
		Arrays.Clear(mPrime);
		Arrays.Clear(kBar);
		Arrays.Clear(tmp);
		return -result;
	}

	private void PkeEncrypt(long[] u, long[] v, byte[] ekPke, byte[] m, byte[] theta, int thetaOff) {
		long[] r2Dense = m_gf2x.Create();
		long[] tmp = m_gf2x.Create();
		// s, h1, h
		byte[] res = new byte[m_n1];
		ReedSolomon.Encode(res, m, m_n1, m_k, m_generatorPoly);
		ReedMuller.Encode(v, res, m_n1, m_mulParam);
		Shake256RandomGenerator randomGenerator = new Shake256RandomGenerator(ekPke, 0, SeedBytes);
		m_gf2x.Random(randomGenerator, tmp);
		randomGenerator.Init(theta, thetaOff, SeedBytes);
		int[] r2Support = SampleSupport2(randomGenerator, m_wr);
		WriteSupportToVector(r2Dense, r2Support, m_wr);
		m_gf2x.Mul(tmp, r2Dense, u);
		Utils.FromByteArrayToLongArray(tmp, ekPke, SeedBytes, m_pkSize - SeedBytes);
		m_gf2x.Mul(tmp, r2Dense, tmp);
		int[] eSupport = SampleSupport2(randomGenerator, m_wr);
		AddSupportTo(tmp, eSupport, m_wr);
		// tmp ^= e
		VectTruncate(tmp);
		Nat.XorTo64(N1N2_BYTE_64, (ulong[])(object)(tmp), (ulong[])(object)(v));
		int[] r1Support = SampleSupport2(randomGenerator, m_wr);
		AddSupportTo(u, r1Support, m_wr);
		// u ^= r1
		Arrays.Clear(r2Support);
		Arrays.Clear(eSupport);
		Arrays.Clear(r1Support);
		m_gf2x.Clear(r2Dense);
		m_gf2x.Clear(tmp);
		Arrays.Clear(res);
	}

	private int BarrettReduce(int x) {
		int q = (int)(((long)x * m_nMu) >>> 32);
		int r = x - m_n - q * m_n;
		return r + ((r >> 31) & m_n);
	}

	/// <summary>
	/// SampleSupport1: rejection-sample <c>weight</c> distinct positions in [0, n) into
	/// <c>support</c>, squeezing one 3-byte little-endian candidate at a time from the XOF and
	/// keeping it when it lies below rejection_threshold_n (so that reduction modulo n is unbiased)
	/// and is not already in the support.
	/// </summary>
	/// <remarks>
	/// <para>
	/// NOTE: this runs on secret data at both of its call sites - it samples the secret key
	/// supports y and x in <c>expandSecretKey</c>, which also happens on every decapsulation of a
	/// key whose expansion is not cached, where the same seed produces the same draw sequence every
	/// time and so any timing variation is a fixed, repeatedly measurable function of the private
	/// key. The work done on each candidate is therefore branch-free and fixed-count: the duplicate
	/// scan visits every slot with no early exit, and an accepted candidate is written by masking
	/// across all slots rather than by indexing with the secret running count. Do not "optimise"
	/// any of that back into a break, a continue, or a <c>support[count]</c> store.
	/// </para><para>
	/// The number of candidates drawn before <c>weight</c> are accepted is data-dependent, which
	/// is inherent to the specified sampler (the reference implementation's loop is the same shape)
	/// and cannot be removed without changing the bytes consumed from the XOF, and therefore the key.</para>
	/// </remarks>
	private void GenerateRandomSupport(int[] support, int weight, Shake256RandomGenerator random) {
		byte[] randBytes = new byte[3];
		int count = 0;
		while (count < weight) {
			random.NextBytes(randBytes);
			int candidate = (randBytes[0] & 0xFF) | ((randBytes[1] & 0xFF) << 8) | ((randBytes[2] & 0xFF) << 16);
			// in range for an unbiased reduction
			int accept = (candidate - m_rejectionThreshold) >> 31;
			int reduced = BarrettReduce(candidate);
			// drop a repeat: every slot is compared, the not-yet-filled ones counting as
			// non-matching, so neither the trip count nor the exit depends on the values
			for (int t = 0; t < weight; ++t) {
				int live = (t - count) >> 31;
				accept &= CDiff(reduced, support[t]) | ~live;
			}
			// store at index count without using count as an index
			for (int t = 0; t < weight; ++t) {
				int hit = accept & ~CDiff(t, count);
				support[t] = (support[t] & ~hit) | (reduced & hit);
			}
			count -= accept;
			// accept is 0 or -1
		}
		Arrays.Clear(randBytes);
	}

	/// <summary>
	/// Constant-time materialisation of a fixed-weight sparse vector (given as its support
	/// indices) into a freshly-zeroed dense long[] target. Branchless mask-OR over every
	/// (i, j) pair, so neither timing nor cache-access patterns leak the secret support.
	/// </summary>
	private void WriteSupportToVector(long[] v, int[] support, int weight) {
		int[] indexTab = new int[m_wr];
		long[] bitTab = new long[m_wr];
		for (int i = 0; i < weight; i++) {
			indexTab[i] = support[i] >>> 6;
			bitTab[i] = 1L << (support[i] & 0x3F);
		}
		for (int i = 0; i < v.Length; i++) {
			long val = 0;
			for (int j = 0; j < weight; j++) {
				int tmp = i - indexTab[j];
				val |= bitTab[j] & ~((tmp | -tmp) >> 31);
			}
			v[i] = val;
		}
	}

	/// <summary>
	/// Constant-time XOR of a fixed-weight sparse vector (given as its support indices) into a
	/// dense long[] target. Equivalent to materialising the sparse vector to a dense long[] and
	/// then XORing it into <c>out</c>, but in a single pass without the dense intermediate.
	/// The (i, j) iteration pattern matches <c>writeSupportToVector</c>'s constant-time
	/// branchless mask-OR, so timing and cache-access do not leak the secret support indices.
	/// </summary>
	private void AddSupportTo(long[] @out, int[] support, int weight) {
		int[] indexTab = new int[m_wr];
		long[] bitTab = new long[m_wr];
		for (int i = 0; i < weight; i++) {
			indexTab[i] = support[i] >>> 6;
			bitTab[i] = 1L << (support[i] & 0x3F);
		}
		for (int i = 0; i < @out.Length; i++) {
			long val = @out[i];
			for (int j = 0; j < weight; j++) {
				int tmp = i - indexTab[j];
				val ^= bitTab[j] & ~((tmp | -tmp) >> 31);
			}
			@out[i] = val;
		}
	}

	private int[] SampleSupport1(Shake256RandomGenerator random, int weight) {
		int[] support = new int[m_wr];
		GenerateRandomSupport(support, weight, random);
		return support;
	}

	private int[] SampleSupport2(Shake256RandomGenerator generator, int weight) {
		byte[] rand = new byte[m_wr << 2];
		generator.XofGetBytes(rand, rand.Length);
		int[] support = new int[m_wr];
		Pack.LittleEndianToInt(rand, 0, support);
		int i = weight;
		while (--i >= 0) {
			int support_i = i + (int)(((support[i] & 0xFFFFFFFFL) * (m_n - i)) >> 32);
			int notFound = -1;
			for (int j = i + 1; j < weight; ++j) {
				notFound &= CDiff(support_i, support[j]);
			}
			support[i] = (~notFound & i) ^ (notFound & support_i);
		}
		return support;
	}

	private void VectTruncate(long[] v) {
		Arrays.Fill(v, N1N2_BYTE_64, (m_n + 63) >> 6, 0L);
	}

	private static int CDiff(int v1, int v2) {
		return ((v1 - v2) | (v2 - v1)) >> 31;
	}

	private static void HashGJ(byte[] output, int bitLength, byte[] hashEkKem, byte[] mOrSigma, int mOrSigmaOff, int mOrSigmaLen, byte[] saltOrCt, int saltOrCtOff, int saltOrCtOffLen, byte domain) {
		Sha3Digest digest = new Sha3Digest(bitLength, CryptoServicePurpose.Internal);
		digest.BlockUpdate(hashEkKem, 0, hashEkKem.Length);
		digest.BlockUpdate(mOrSigma, mOrSigmaOff, mOrSigmaLen);
		digest.BlockUpdate(saltOrCt, saltOrCtOff, saltOrCtOffLen);
		digest.Update(domain);
		digest.DoFinal(output, 0);
	}

	private static void HashHI(byte[] output, int bitLength, byte[] @in, int inLen, byte domain) {
		Sha3Digest digest = new Sha3Digest(bitLength, CryptoServicePurpose.Internal);
		digest.BlockUpdate(@in, 0, inLen);
		digest.Update(domain);
		digest.DoFinal(output, 0);
	}
}
