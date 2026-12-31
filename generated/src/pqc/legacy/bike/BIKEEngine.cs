namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class BikeEngine {
	// degree of R
	private int r;

	// the row weight
	private int w;

	// Hamming weight of h0, h1
	private int hw;

	// the error weight
	private int t;

	//the shared secret size
	//    private int l;
	// number of iterations in BGF decoder
	private int nbIter;

	// tau
	private int tau;

	private readonly BikeRing bikeRing;

	private int L_BYTE;

	private int R_BYTE;

	private int R2_BYTE;

	public BikeEngine(int r, int w, int t, int l, int nbIter, int tau) {
		this.r = r;
		this.w = w;
		this.t = t;
		//        this.l = l;
		this.nbIter = nbIter;
		this.tau = tau;
		this.hw = this.w / 2;
		this.L_BYTE = l / 8;
		this.R_BYTE = (r + 7) >>> 3;
		this.R2_BYTE = (2 * r + 7) >>> 3;
		this.bikeRing = new BikeRing(r);
	}

	public virtual int SessionKeySize {
		get {
			return L_BYTE;
		}
	}

	private byte[] FunctionH(byte[] seed) {
		byte[] res = new byte[2 * R_BYTE];
		IXof digest = new ShakeDigest(256);
		digest.BlockUpdate(seed, 0, seed.Length);
		BikeUtilities.GenerateRandomByteArray(res, 2 * r, t, digest);
		return res;
	}

	private void FunctionL(byte[] e0, byte[] e1, byte[] result) {
		byte[] hashRes = new byte[48];
		Sha3Digest digest = new Sha3Digest(384);
		digest.BlockUpdate(e0, 0, e0.Length);
		digest.BlockUpdate(e1, 0, e1.Length);
		digest.DoFinal(hashRes, 0);
		JavaSystem.Arraycopy(hashRes, 0, result, 0, L_BYTE);
	}

	private void FunctionK(byte[] m, byte[] c0, byte[] c1, byte[] result) {
		byte[] hashRes = new byte[48];
		Sha3Digest digest = new Sha3Digest(384);
		digest.BlockUpdate(m, 0, m.Length);
		digest.BlockUpdate(c0, 0, c0.Length);
		digest.BlockUpdate(c1, 0, c1.Length);
		digest.DoFinal(hashRes, 0);
		JavaSystem.Arraycopy(hashRes, 0, result, 0, L_BYTE);
	}

	/// <summary>
	/// Generate key pairs
	/// - Secret key : (h0, h1, sigma)
	/// - Public key: h
	/// </summary>
	/// <param name="h0">h0</param>
	/// <param name="h1">h1</param>
	/// <param name="sigma">sigma</param>
	/// <param name="h">h</param>
	/// <param name="random">Secure Random</param>
	public virtual void GenKeyPair(byte[] h0, byte[] h1, byte[] sigma, byte[] h, SecureRandom random) {
		//         Randomly generate seeds
		byte[] seeds = new byte[64];
		random.NextBytes(seeds);
		IXof digest = new ShakeDigest(256);
		digest.BlockUpdate(seeds, 0, L_BYTE);
		//      1. Randomly generate h0, h1
		BikeUtilities.GenerateRandomByteArray(h0, r, hw, digest);
		BikeUtilities.GenerateRandomByteArray(h1, r, hw, digest);
		long[] h0Element = ((long[])(object)bikeRing.Create());
		long[] h1Element = ((long[])(object)bikeRing.Create());
		bikeRing.DecodeBytes(h0, (ulong[])(object)(h0Element));
		bikeRing.DecodeBytes(h1, (ulong[])(object)(h1Element));
		// 2. Compute h
		long[] t = ((long[])(object)bikeRing.Create());
		bikeRing.Inv((ulong[])(object)(h0Element), (ulong[])(object)(t));
		bikeRing.Multiply((ulong[])(object)(t), (ulong[])(object)(h1Element), (ulong[])(object)(t));
		bikeRing.EncodeBytes((ulong[])(object)(t), h);
		//3. Parse seed2 as sigma
		JavaSystem.Arraycopy(seeds, L_BYTE, sigma, 0, sigma.Length);
	}

	/// <summary>
	/// KEM Encapsulation
	/// - Input: h
	/// - Output: (c0,c1,k)
	/// </summary>
	/// <param name="c0">ciphertext</param>
	/// <param name="c1">ciphertext</param>
	/// <param name="k">session key</param>
	/// <param name="h">public key</param>
	/// <param name="random">Secure Random</param>
	public virtual void Encaps(byte[] c0, byte[] c1, byte[] k, byte[] h, SecureRandom random) {
		// 1. Randomly generate m by using seed1
		byte[] m = new byte[L_BYTE];
		random.NextBytes(m);
		// 2. Calculate e0, e1
		byte[] eBytes = FunctionH(m);
		byte[] e0Bytes = new byte[R_BYTE];
		byte[] e1Bytes = new byte[R_BYTE];
		SplitEBytes(eBytes, e0Bytes, e1Bytes);
		long[] e0Element = ((long[])(object)bikeRing.Create());
		long[] e1Element = ((long[])(object)bikeRing.Create());
		bikeRing.DecodeBytes(e0Bytes, (ulong[])(object)(e0Element));
		bikeRing.DecodeBytes(e1Bytes, (ulong[])(object)(e1Element));
		// 3. Calculate c
		long[] t = ((long[])(object)bikeRing.Create());
		bikeRing.DecodeBytes(h, (ulong[])(object)(t));
		bikeRing.Multiply((ulong[])(object)(t), (ulong[])(object)(e1Element), (ulong[])(object)(t));
		bikeRing.Add((ulong[])(object)(t), (ulong[])(object)(e0Element), (ulong[])(object)(t));
		bikeRing.EncodeBytes((ulong[])(object)(t), c0);
		//calculate c1
		FunctionL(e0Bytes, e1Bytes, c1);
		Bytes.XorTo(L_BYTE, m, c1);
		// 4. Calculate K
		FunctionK(m, c0, c1, k);
	}

	/// <summary>
	/// KEM Decapsulation
	/// - Input: (h0, h1, sigma), (c0, c1)
	/// - Output: k
	/// </summary>
	/// <param name="h0">private key</param>
	/// <param name="h1">private key</param>
	/// <param name="sigma">private key</param>
	/// <param name="c0">ciphertext</param>
	/// <param name="c1">ciphertext</param>
	/// <param name="k">session key</param>
	public virtual void Decaps(byte[] k, byte[] h0, byte[] h1, byte[] sigma, byte[] c0, byte[] c1) {
		// Get compact version of h0, h1
		int[] h0Compact = new int[hw];
		int[] h1Compact = new int[hw];
		ConvertToCompact(h0Compact, h0);
		ConvertToCompact(h1Compact, h1);
		// Compute syndrome
		byte[] syndrome = ComputeSyndrome(c0, h0);
		// 1. Compute e'
		byte[] ePrimeBits = BGFDecoder(syndrome, h0Compact, h1Compact);
		byte[] ePrimeBytes = new byte[2 * R_BYTE];
		BikeUtilities.FromBitArrayToByteArray(ePrimeBytes, ePrimeBits, 0, 2 * r);
		byte[] e0Bytes = new byte[R_BYTE];
		byte[] e1Bytes = new byte[R_BYTE];
		SplitEBytes(ePrimeBytes, e0Bytes, e1Bytes);
		// 2. Compute m'
		byte[] mPrime = new byte[L_BYTE];
		FunctionL(e0Bytes, e1Bytes, mPrime);
		Bytes.XorTo(L_BYTE, c1, mPrime);
		// 3. Compute K
		// Implicit rejection (Fujisaki-Okamoto): select the real seed m' on a matching
		// re-encryption and the secret-key seed sigma otherwise. The select must be branchless
		// so decapsulation timing does not leak the FO oracle bit, per Qian Guo, Thomas Johansson,
		// Alexander Nilsson, "A key-recovery timing attack on post-quantum primitives using the
		// Fujisaki-Okamoto transformation and its application on FrodoKEM" (CRYPTO 2020).
		byte[] wlist = FunctionH(mPrime);
		int match = CtVerify(ePrimeBytes, wlist);
		Bytes.CMov(L_BYTE, ~match, sigma, mPrime);
		FunctionK(mPrime, c0, c1, k);
	}

	/// <summary>
	/// Constant-time comparison of the first R2_BYTE bytes of <c>a</c> and <c>b</c>: returns an
	/// all-ones mask (-1) when they are equal and 0 otherwise, with no input-dependent branch.
	/// </summary>
	private int CtVerify(byte[] a, byte[] b) {
		int v = 0;
		for (int i = 0; i < R2_BYTE; i++) {
			v |= ((sbyte)a[i] ^ (sbyte)b[i]);
		}
		return unchecked((int)(Nat.CZero(unchecked((uint)(v)))));
	}

	private byte[] ComputeSyndrome(byte[] c0, byte[] h0) {
		long[] t = ((long[])(object)bikeRing.Create());
		long[] u = ((long[])(object)bikeRing.Create());
		bikeRing.DecodeBytes(c0, (ulong[])(object)(t));
		bikeRing.DecodeBytes(h0, (ulong[])(object)(u));
		bikeRing.Multiply((ulong[])(object)(t), (ulong[])(object)(u), (ulong[])(object)(t));
		return bikeRing.EncodeBitsTransposed((ulong[])(object)(t));
	}

	private byte[] BGFDecoder(byte[] s, int[] h0Compact, int[] h1Compact) {
		byte[] e = new byte[2 * r];
		// Get compact column version
		int[] h0CompactCol = GetColumnFromCompactVersion(h0Compact);
		int[] h1CompactCol = GetColumnFromCompactVersion(h1Compact);
		byte[] black = new byte[2 * r];
		byte[] ctrs = new byte[r];
		{
			byte[] gray = new byte[2 * r];
			int T = Threshold(BikeUtilities.GetHammingWeight(s), r);
			BFIter(s, e, T, h0Compact, h1Compact, h0CompactCol, h1CompactCol, black, gray, ctrs);
			BFMaskedIter(s, e, black, (hw + 1) / 2 + 1, h0Compact, h1Compact, h0CompactCol, h1CompactCol);
			BFMaskedIter(s, e, gray, (hw + 1) / 2 + 1, h0Compact, h1Compact, h0CompactCol, h1CompactCol);
		}
		for (int i = 1; i < nbIter; i++) {
			Arrays.Fill(black, unchecked((byte)(0)));
			int T = Threshold(BikeUtilities.GetHammingWeight(s), r);
			BFIter2(s, e, T, h0Compact, h1Compact, h0CompactCol, h1CompactCol, ctrs);
		}
		// Always return the recovered error vector e, even when the syndrome did not clear
		// (a decoding failure). Returning null here previously caused a NullPointerException in
		// decaps() before the implicit-rejection step, turning a decoding failure into an
		// observable decryption-failure oracle (and an uncaught crash on malformed input). The FO
		// re-encryption check in decaps() rejects a bad decode by selecting sigma instead.
		return e;
	}

	private void BFIter(byte[] s, byte[] e, int T, int[] h0Compact, int[] h1Compact, int[] h0CompactCol, int[] h1CompactCol, byte[] black, byte[] gray, byte[] ctrs) {
		// calculate for h0compact
		{
			CtrAll(h0CompactCol, s, ctrs);
			{
				int count = ctrs[0] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
				e[0] ^= (byte)ctrBit1;
				black[0] = (byte)ctrBit1;
				gray[0] = (byte)ctrBit2;
			}
			for (int j = 1; j < r; j++) {
				int count = ctrs[j] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
				e[r - j] ^= (byte)ctrBit1;
				black[j] = (byte)ctrBit1;
				gray[j] = (byte)ctrBit2;
			}
		}
		// calculate for h1Compact
		{
			CtrAll(h1CompactCol, s, ctrs);
			{
				int count = ctrs[0] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
				e[r] ^= (byte)ctrBit1;
				black[r] = (byte)ctrBit1;
				gray[r] = (byte)ctrBit2;
			}
			for (int j = 1; j < r; j++) {
				int count = ctrs[j] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				int ctrBit2 = ((count - (T - tau)) >> 31) + 1;
				e[r + r - j] ^= (byte)ctrBit1;
				black[r + j] = (byte)ctrBit1;
				gray[r + j] = (byte)ctrBit2;
			}
		}
		// recompute syndrome
		for (int i = 0; i < 2 * r; i++) {
			// constant time - depends on secret value
			RecomputeSyndrome(s, i, h0Compact, h1Compact, (black[i] != 0));
		}
	}

	private void BFIter2(byte[] s, byte[] e, int T, int[] h0Compact, int[] h1Compact, int[] h0CompactCol, int[] h1CompactCol, byte[] ctrs) {
		int[] updatedIndices = new int[2 * r];
		// calculate for h0compact
		{
			CtrAll(h0CompactCol, s, ctrs);
			{
				int count = ctrs[0] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				e[0] ^= (byte)ctrBit1;
				updatedIndices[0] = ctrBit1;
			}
			for (int j = 1; j < r; j++) {
				int count = ctrs[j] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				e[r - j] ^= (byte)ctrBit1;
				updatedIndices[j] = ctrBit1;
			}
		}
		// calculate for h1Compact
		{
			CtrAll(h1CompactCol, s, ctrs);
			{
				int count = ctrs[0] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				e[r] ^= (byte)ctrBit1;
				updatedIndices[r] = ctrBit1;
			}
			for (int j = 1; j < r; j++) {
				int count = ctrs[j] & 0xFF;
				int ctrBit1 = ((count - T) >> 31) + 1;
				e[r + r - j] ^= (byte)ctrBit1;
				updatedIndices[r + j] = ctrBit1;
			}
		}
		// recompute syndrome
		for (int i = 0; i < 2 * r; i++) {
			// constant time - depends on secret value
			RecomputeSyndrome(s, i, h0Compact, h1Compact, updatedIndices[i] == 1);
		}
	}

	private void BFMaskedIter(byte[] s, byte[] e, byte[] mask, int T, int[] h0Compact, int[] h1Compact, int[] h0CompactCol, int[] h1CompactCol) {
		int[] updatedIndices = new int[2 * r];
		for (int j = 0; j < r; j++) {
			if (mask[j] == 1) {
				// constant time - depends on secret value
				bool isCtrGtEqT = Ctr(h0CompactCol, s, j) >= T;
				UpdateNewErrorIndex(e, j, isCtrGtEqT);
				updatedIndices[j] = isCtrGtEqT ? 1 : 0;
			}
		}
		for (int j = 0; j < r; j++) {
			if (mask[r + j] == 1) {
				// constant time - depends on secret value
				bool isCtrGtEqT = Ctr(h1CompactCol, s, j) >= T;
				UpdateNewErrorIndex(e, r + j, isCtrGtEqT);
				updatedIndices[r + j] = isCtrGtEqT ? 1 : 0;
			}
		}
		// recompute syndrome
		for (int i = 0; i < 2 * r; i++) {
			// constant time - depends on secret value
			RecomputeSyndrome(s, i, h0Compact, h1Compact, updatedIndices[i] == 1);
		}
	}

	private int Threshold(int hammingWeight, int r) {
		switch (r) {
		case 12323:
			return ThresholdFromParameters(hammingWeight, 0.0069722, 13.530, 36);
		case 24659:
			return ThresholdFromParameters(hammingWeight, 0.005265, 15.2588, 52);
		case 40973:
			return ThresholdFromParameters(hammingWeight, 0.00402312, 17.8785, 69);
		default:
			throw new System.ArgumentException();
		}
		//        return res;
	}

	private static int ThresholdFromParameters(int hammingWeight, double dm, double da, int min) {
		return JavaMath.Max(min, (int)JavaMath.Floor(dm * hammingWeight + da));
	}

	private int Ctr(int[] hCompactCol, byte[] s, int j) {
		//        assert 0 <= j && j < r;
		int count = 0;
		int i = 0;
		int limit = hw - 4;
		while (i <= limit) {
			int sPos0 = hCompactCol[i + 0] + j - r;
			int sPos1 = hCompactCol[i + 1] + j - r;
			int sPos2 = hCompactCol[i + 2] + j - r;
			int sPos3 = hCompactCol[i + 3] + j - r;
			sPos0 += (sPos0 >> 31) & r;
			sPos1 += (sPos1 >> 31) & r;
			sPos2 += (sPos2 >> 31) & r;
			sPos3 += (sPos3 >> 31) & r;
			count += s[sPos0] & 0xFF;
			count += s[sPos1] & 0xFF;
			count += s[sPos2] & 0xFF;
			count += s[sPos3] & 0xFF;
			i += 4;
		}
		while (i < hw) {
			int sPos = hCompactCol[i] + j - r;
			sPos += (sPos >> 31) & r;
			count += s[sPos] & 0xFF;
			++i;
		}
		return count;
	}

	private void CtrAll(int[] hCompactCol, byte[] s, byte[] ctrs) {
		{
			int col = hCompactCol[0];
			int neg = r - col;
			JavaSystem.Arraycopy(s, col, ctrs, 0, neg);
			JavaSystem.Arraycopy(s, 0, ctrs, neg, col);
		}
		for (int i = 1; i < hw; ++i) {
			int col = hCompactCol[i];
			int neg = r - col;
			int j = 0;
			// TODO Vectorization when available
			{
				int jLimit = neg - 4;
				while (j <= jLimit) {
					ctrs[j + 0] = unchecked((byte)((sbyte)ctrs[j + 0] + (s[col + j + 0] & 0xFF)));
					ctrs[j + 1] = unchecked((byte)((sbyte)ctrs[j + 1] + (s[col + j + 1] & 0xFF)));
					ctrs[j + 2] = unchecked((byte)((sbyte)ctrs[j + 2] + (s[col + j + 2] & 0xFF)));
					ctrs[j + 3] = unchecked((byte)((sbyte)ctrs[j + 3] + (s[col + j + 3] & 0xFF)));
					j += 4;
				}
			}
			{
				while (j < neg) {
					ctrs[j] = unchecked((byte)((sbyte)ctrs[j] + (s[col + j] & 0xFF)));
					++j;
				}
			}
			int k = neg;
			// TODO Vectorization when available
			{
				int kLimit = r - 4;
				while (k <= kLimit) {
					ctrs[k + 0] = unchecked((byte)((sbyte)ctrs[k + 0] + (s[k + 0 - neg] & 0xFF)));
					ctrs[k + 1] = unchecked((byte)((sbyte)ctrs[k + 1] + (s[k + 1 - neg] & 0xFF)));
					ctrs[k + 2] = unchecked((byte)((sbyte)ctrs[k + 2] + (s[k + 2 - neg] & 0xFF)));
					ctrs[k + 3] = unchecked((byte)((sbyte)ctrs[k + 3] + (s[k + 3 - neg] & 0xFF)));
					k += 4;
				}
			}
			{
				while (k < r) {
					ctrs[k] = unchecked((byte)((sbyte)ctrs[k] + (s[k - neg] & 0xFF)));
					++k;
				}
			}
		}
	}

	// Convert a polynomial in GF2 to an array of positions of which the coefficients of the polynomial are equals to 1
	private void ConvertToCompact(int[] compactVersion, byte[] h) {
		// maximum size of this array is the Hamming weight of the polynomial
		int count = 0;
		int mask;
		for (int i = 0; i < R_BYTE; i++) {
			for (int j = 0; j < 8; j++) {
				if ((i * 8 + j) == this.r) {
					break;
				}
				mask = (((sbyte)h[i] >> j) & 1);
				// constant time - depends on secret value
				// if mask == 1 compactVersion = (i * 8 + j)
				// is mask == 0 compactVersion = compactVersion
				compactVersion[count] = (i * 8 + j) & -mask | compactVersion[count] & ~-mask;
				count = (count + mask) % hw;
			}
		}
	}

	private int[] GetColumnFromCompactVersion(int[] hCompact) {
		int[] hCompactColumn = new int[hw];
		if (hCompact[0] == 0) {
			hCompactColumn[0] = 0;
			for (int i = 1; i < hw; i++) {
				hCompactColumn[i] = r - hCompact[hw - i];
			}
		}
		else {
			for (int i = 0; i < hw; i++) {
				hCompactColumn[i] = r - hCompact[hw - 1 - i];
			}
		}
		return hCompactColumn;
	}

	private void RecomputeSyndrome(byte[] syndrome, int index, int[] h0Compact, int[] h1Compact, bool isOne) {
		int bit = isOne ? 1 : 0;
		if (index < r) {
			for (int i = 0; i < hw; i++) {
				if (h0Compact[i] <= index) {
					syndrome[index - h0Compact[i]] = unchecked((byte)(syndrome[index - h0Compact[i]] ^ (bit)));
				}
				else {
					syndrome[r + index - h0Compact[i]] = unchecked((byte)(syndrome[r + index - h0Compact[i]] ^ (bit)));
				}
			}
		}
		else {
			for (int i = 0; i < hw; i++) {
				if (h1Compact[i] <= (index - r)) {
					syndrome[(index - r) - h1Compact[i]] = unchecked((byte)(syndrome[(index - r) - h1Compact[i]] ^ (bit)));
				}
				else {
					syndrome[r - h1Compact[i] + (index - r)] = unchecked((byte)(syndrome[r - h1Compact[i] + (index - r)] ^ (bit)));
				}
			}
		}
	}

	private void SplitEBytes(byte[] e, byte[] e0, byte[] e1) {
		int partial = r & 7;
		JavaSystem.Arraycopy(e, 0, e0, 0, R_BYTE - 1);
		byte split = e[R_BYTE - 1];
		byte mask = (byte)(-1 << partial);
		e0[R_BYTE - 1] = (byte)((sbyte)split & ~(sbyte)mask);
		byte c = (byte)((sbyte)split & (sbyte)mask);
		for (int i = 0; i < R_BYTE; ++i) {
			byte next = e[R_BYTE + i];
			e1[i] = (byte)(((sbyte)next << (8 - partial)) | ((c & 0xFF) >>> partial));
			c = next;
		}
	}

	private void UpdateNewErrorIndex(byte[] e, int index, bool isOne) {
		int newIndex = index;
		if (index != 0 && index != r) {
			if (index > r) {
				newIndex = 2 * r - index + r;
			}
			else {
				newIndex = r - index;
			}
		}
		e[newIndex] = unchecked((byte)(e[newIndex] ^ (isOne ? 1 : 0)));
	}
}
