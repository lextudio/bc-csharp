namespace Org.BouncyCastle.Pqc.Crypto.Mayo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Gf16 = Org.BouncyCastle.Math.Raw.Gf16;

public partial class MayoParameters {
	/*
	 * Whipping schedules. The schedule for k is a symmetric k x k matrix whose entries are the
	 * k*(k+1)/2 labels 0 .. k*(k+1)/2 - 1, each appearing once as an unordered pair {i,j}: label l
	 * is the exponent of z used for the E_{i,j} whose position is given by the table. A table holds
	 * one (row, column) pair per label, so it has k*(k+1) entries and table[2*l] >= table[2*l + 1].
	 *
	 * Round 3 made these explicit; round 2 derived the label from the position as
	 * l(i,j) = i*k - i*(i+1)/2 + j. The new schedules are MDS - every square submatrix of Z has
	 * full rank - which denies the claw-finding attacks that the low-rank submatrices of the old
	 * implicit assignment permitted.
	 */
	// k = 5 (MAYO-2)
	private static readonly int[] WHIP_POS_5 = new int[] { 1, 1, 3, 2, 4, 1, 2, 0, 3, 0, 4, 2, 4, 0, 4, 4, 2, 2, 4, 3, 3, 1, 0, 0, 3, 3, 1, 0, 2, 1 };

	// k = 10 (MAYO-1)
	private static readonly int[] WHIP_POS_10 = new int[] { 5, 1, 6, 4, 8, 5, 8, 8, 9, 2, 8, 0, 1, 1, 2, 0, 7, 2, 9, 7, 0, 0, 6, 1, 6, 0, 5, 5, 7, 1, 3, 3, 3, 2, 7, 5, 9, 4, 4, 1, 7, 6, 8, 2, 4, 4, 8, 3, 5, 0, 1, 0, 5, 3, 9, 0, 9, 9, 8, 7, 5, 2, 9, 8, 7, 0, 5, 4, 9, 3, 7, 4, 6, 6, 8, 1, 7, 7, 4, 3, 4, 0, 8, 4, 4, 2, 9, 6, 3, 0, 2, 1, 6, 5, 9, 5, 6, 3, 8, 6, 3, 1, 2, 2, 9, 1, 6, 2, 7, 3 };

	// k = 11 (MAYO-3)
	private static readonly int[] WHIP_POS_11 = new int[] { 5, 4, 9, 6, 10, 8, 8, 5, 4, 0, 4, 3, 2, 2, 5, 0, 10, 5, 9, 8, 7, 3, 3, 1, 9, 1, 1, 0, 7, 0, 3, 2, 6, 2, 10, 6, 3, 3, 5, 1, 10, 1, 5, 3, 5, 5, 10, 4, 9, 3, 8, 8, 7, 7, 6, 5, 6, 3, 7, 4, 8, 6, 10, 3, 3, 0, 10, 10, 7, 2, 0, 0, 8, 1, 6, 6, 4, 4, 2, 0, 6, 0, 10, 7, 2, 1, 8, 0, 8, 2, 7, 6, 9, 2, 5, 2, 9, 5, 7, 1, 10, 2, 8, 3, 8, 7, 9, 9, 8, 4, 1, 1, 6, 4, 4, 2, 6, 1, 9, 7, 9, 4, 7, 5, 9, 0, 4, 1, 10, 0, 10, 9 };

	// k = 12 (MAYO-5)
	private static readonly int[] WHIP_POS_12 = new int[] { 5, 0, 9, 5, 7, 4, 11, 9, 8, 4, 6, 3, 6, 4, 1, 1, 10, 3, 9, 1, 7, 2, 10, 2, 7, 0, 11, 10, 6, 6, 11, 1, 4, 3, 9, 3, 7, 3, 11, 2, 9, 0, 10, 5, 6, 5, 8, 5, 4, 0, 6, 0, 3, 2, 5, 4, 9, 9, 7, 6, 1, 0, 6, 1, 11, 0, 8, 8, 9, 2, 8, 1, 10, 8, 2, 1, 11, 4, 10, 7, 8, 2, 4, 4, 8, 3, 4, 1, 8, 6, 5, 2, 10, 9, 7, 1, 11, 5, 7, 5, 10, 10, 9, 4, 2, 0, 3, 0, 6, 2, 3, 1, 11, 7, 10, 0, 7, 7, 9, 7, 5, 3, 3, 3, 0, 0, 5, 5, 2, 2, 9, 6, 11, 11, 8, 7, 10, 4, 10, 1, 5, 1, 8, 0, 11, 6, 9, 8, 11, 8, 11, 3, 4, 2, 10, 6 };

	public static readonly MayoParameters mayo1 = new MayoParameters("MAYO-1", 88, 80, 8, 10, new int[] { 2, 0, 4, 2 }, WHIP_POS_10, 24, 24, 32, 24);

	public static readonly MayoParameters mayo2 = new MayoParameters("MAYO-2", 86, 64, 13, 5, new int[] { 8, 0, 2, 8 }, WHIP_POS_5, 24, 24, 32, 24);

	public static readonly MayoParameters mayo3 = new MayoParameters("MAYO-3", 118, 108, 10, 11, new int[] { 8, 0, 1, 7 }, WHIP_POS_11, 32, 32, 48, 32);

	public static readonly MayoParameters mayo5 = new MayoParameters("MAYO-5", 154, 142, 12, 12, new int[] { 4, 0, 8, 1 }, WHIP_POS_12, 40, 40, 64, 40);

	private readonly string name;

	private readonly int n;

	private readonly int m;

	private readonly int mVecLimbs;

	private readonly int o;

	private readonly int v;

	private readonly int ACols;

	private readonly int k;

	//private final int q; q = 16
	private readonly int mBytes;

	private readonly int OBytes;

	private readonly int vBytes;

	private readonly int rBytes;

	private readonly int P1Bytes;

	private readonly int P2Bytes;

	private readonly int cskBytes;

	private readonly int cpkBytes;

	private readonly int sigBytes;

	private readonly int[] fTail;

	private readonly byte[] fTailTab;

	private readonly int[] whipPos;

	private readonly int saltBytes;

	private readonly int digestBytes;

	private const int pkSeedBytes = 16;

	private readonly int skSeedBytes;

	private MayoParameters(string name, int n, int m, int o, int k, int[] fTail, int[] whipPos, int cskBytes, int saltBytes, int digestBytes, int skSeedBytes) {
		this.name = name;
		this.n = n;
		this.m = m;
		this.o = o;
		this.k = k;
		this.fTail = fTail;
		this.fTailTab = FTailTab(fTail);
		this.whipPos = whipPos;
		this.cskBytes = cskBytes;
		this.saltBytes = saltBytes;
		this.digestBytes = digestBytes;
		this.skSeedBytes = skSeedBytes;
		// derived sizes, checked against the spec by MayoParametersTest; m must be even (m / 2 packed bytes)
		if ((m & 1) != 0) {
			throw new System.ArgumentException("m must be even: " + name);
		}
		int v = n - o;
		int mBytes = (m + 1) >> 1;
		// the v vinegar variables, and A's columns: one per oil variable of each of the k vectors, plus the constant
		this.v = v;
		this.ACols = k * o + 1;
		// an m-vector is m nibbles bit-sliced into ceil(m / 16) limbs, m / 2 bytes packed
		this.mVecLimbs = (m + 15) >> 4;
		this.mBytes = mBytes;
		// a nibble per GF(16) element, rounded up to whole bytes
		this.OBytes = (v * o + 1) >> 1;
		this.vBytes = (v + 1) >> 1;
		this.rBytes = (k * o + 1) >> 1;
		// P1: v x v upper triangle, P2: v x o, P3: o x o upper triangle; signature: k * n nibbles, salt
		this.P1Bytes = ((v * (v + 1)) >> 1) * mBytes;
		this.P2Bytes = v * o * mBytes;
		this.cpkBytes = pkSeedBytes + ((o * (o + 1)) >> 1) * mBytes;
		this.sigBytes = ((k * n + 1) >> 1) + saltBytes;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int M {
		get {
			return m;
		}
	}

	public virtual int MVecLimbs {
		get {
			return mVecLimbs;
		}
	}

	public virtual int O {
		get {
			return o;
		}
	}

	/// <summary>The number of vinegar variables, n - o.</summary>
	public virtual int V {
		get {
			return v;
		}
	}

	/// <summary>The number of columns of the linear system solved when signing, k * o + 1.</summary>
	public virtual int GetACols() {
		return ACols;
	}

	public virtual int K {
		get {
			return k;
		}
	}

	public virtual int MBytes {
		get {
			return mBytes;
		}
	}

	public virtual int GetOBytes() {
		return OBytes;
	}

	public virtual int VBytes {
		get {
			return vBytes;
		}
	}

	public virtual int RBytes {
		get {
			return rBytes;
		}
	}

	/// <summary>
	/// The size of packed P1, <c>v(v + 1) / 2</c> m-vectors of <c>m_bytes</c> each - 129600 bytes
	/// for MAYO-1. Note this is not the bound for an array of P1's limbs, which is
	/// <see cref="MayoParameters.P1Limbs"/>: the two differ whenever m is not a multiple of 16, an m-vector's last
	/// limb then being only partly filled.
	/// </summary>
	/// <remarks>
	/// Deprecated. the library neither produces nor accepts a packed P1 - the keystream
	/// <c>MVecKeystream</c> derives P1 from the public seed a chunk at a time, writing limbs - so
	/// there is nothing this size describes, and no replacement for it.
	/// </remarks>
	public virtual int GetP1Bytes() {
		return P1Bytes;
	}

	/// <summary>
	/// The size of packed P2, <c>v * o</c> m-vectors of <c>m_bytes</c> each - 25600 bytes for
	/// MAYO-1. Note this is not the bound for an array of P2's limbs, which is
	/// <see cref="MayoParameters.P2Limbs"/>: the two differ whenever m is not a multiple of 16, an m-vector's last
	/// limb then being only partly filled.
	/// </summary>
	/// <remarks>
	/// Deprecated. the library neither produces nor accepts a packed P2 - the keystream
	/// <c>MVecKeystream</c> derives P2 from the public seed a chunk at a time, writing limbs - so
	/// there is nothing this size describes, and no replacement for it.
	/// </remarks>
	public virtual int GetP2Bytes() {
		return P2Bytes;
	}

	public virtual int CskBytes {
		get {
			return cskBytes;
		}
	}

	public virtual int CpkBytes {
		get {
			return cpkBytes;
		}
	}

	public virtual int SigBytes {
		get {
			return sigBytes;
		}
	}

	/// <summary>
	/// The tail of the reduction polynomial f(z), lowest coefficient first. Returns a copy: the
	/// four parameter sets are process-wide singletons, so handing out the live array would let
	/// any caller change the field BC reduces by for every subsequent signature.
	/// </summary>
	public virtual int[] GetFTail() {
		return Arrays.Clone(fTail);
	}

	/// <summary>
	/// The array <see cref="MayoParameters.GetFTail"/> hands out a copy of, for a caller inside this package.
	/// </summary>
	/// <remarks>
	/// To be read and never written, for the reason that accessor copies: the parameter sets are
	/// process-wide singletons, so a caller that changed this would change what BC reduces by for
	/// every subsequent signature. The signer reads it in computeRHS, so once per ctr attempt,
	/// and has no use for a copy of four ints; computeA reads <c>fTailTab()</c> instead. Both
	/// take the tail's length from this array rather than assuming the four every parameter set
	/// has.
	/// </remarks>
	internal virtual int[] FTail() {
		return fTail;
	}

	/// <summary>
	/// The tail of f(z) weighted by the four powers of two, on the terms <c>fTail()</c> gives:
	/// entry <c>4 * i + j</c> is <c>fTail[i]</c> times <c>1 &lt;&lt; j</c> in GF(16), which is what
	/// the last pass of MayoSigner.computeA multiplies a nibble's four bits by. Four products to
	/// a coefficient of the tail, of the parameter set and nothing else, so they are computed here
	/// rather than on every ctr attempt of every signature.
	/// </summary>
	internal virtual byte[] FTailTab() {
		return fTailTab;
	}

	private static byte[] FTailTab(int[] fTail) {
		byte[] tab = new byte[fTail.Length << 2];
		for (int i = 0, idx = 0; i != fTail.Length; i++) {
			tab[idx++] = (byte)Gf16.Mul(fTail[i], 1);
			tab[idx++] = (byte)Gf16.Mul(fTail[i], 2);
			tab[idx++] = (byte)Gf16.Mul(fTail[i], 4);
			tab[idx++] = (byte)Gf16.Mul(fTail[i], 8);
		}
		return tab;
	}

	/// <summary>
	/// The whipping schedule for this parameter set's k: <c>table[2 * l]</c> and
	/// <c>table[2 * l + 1]</c> are the row and column of the E_{i,j} carrying label l, with
	/// <c>table[2 * l] &gt;= table[2 * l + 1]</c>.
	/// </summary>
	/// <remarks>
	/// To be read and never written, on the terms <c>fTail()</c> gives; unlike the tail it has
	/// no public accessor, nothing outside this package having a use for it. It is the larger of
	/// the two - 110 ints for MAYO-1, 30 for MAYO-2, 132 for MAYO-3 and 156 for MAYO-5 - and is
	/// read in the same two places.
	/// </remarks>
	internal virtual int[] WhipPos() {
		return whipPos;
	}

	public virtual int SaltBytes {
		get {
			return saltBytes;
		}
	}

	public virtual int DigestBytes {
		get {
			return digestBytes;
		}
	}

	public virtual int PkSeedBytes {
		get {
			return pkSeedBytes;
		}
	}

	public virtual int SkSeedBytes {
		get {
			return skSeedBytes;
		}
	}

	/// <summary>Computes: (v * (v + 1) / 2) * mVecLimbs</summary>
	public virtual int P1Limbs {
		get {
			return ((v * (v + 1)) >> 1) * mVecLimbs;
		}
	}

	/// <summary>Computes: v * o * mVecLimbs</summary>
	public virtual int P2Limbs {
		get {
			return v * o * mVecLimbs;
		}
	}

	/// <summary>Computes: (o * (o + 1) / 2) * mVecLimbs</summary>
	public virtual int P3Limbs {
		get {
			return ((o * (o + 1)) >> 1) * mVecLimbs;
		}
	}
}
