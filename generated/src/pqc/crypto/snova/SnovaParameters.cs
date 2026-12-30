namespace Org.BouncyCastle.Pqc.Crypto.Snova;

using Org.BouncyCastle.Sharpen;

/*
 * Parameter sets for SNOVA, as specified for round 3 of the NIST additional digital signatures
 * process (SNOVA v3.0).
 * <p>
 * A set is the tuple (v, o, q, l, r, m1, m2): v vinegar and o oil variables, each an l x r matrix
 * over GF(q), with q = 16 here; m1 public matrices; and m2 = o * l * r equations. The nine sets
 * are those of Table 5 of the specification, named for their security category (I, III, V) and
 * their emphasis: K for a small public key, B for a balance of key and signature size, S for a
 * small signature. Each set comes with the public key expanded either by SHAKE128 (the default,
 * unsuffixed name) or by AES-128-CTR (the {@code _AES} name).
 * </p>
 */
public partial class SnovaParameters {
	// SHAKE128 public-key expansion
	public static readonly SnovaParameters SNOVA_I_K = new SnovaParameters("SNOVA_I_K", 29, 3, 4, 8, 5, true);

	public static readonly SnovaParameters SNOVA_I_B = new SnovaParameters("SNOVA_I_B", 27, 4, 4, 6, 5, true);

	public static readonly SnovaParameters SNOVA_I_S = new SnovaParameters("SNOVA_I_S", 27, 5, 4, 4, 5, true);

	public static readonly SnovaParameters SNOVA_III_K = new SnovaParameters("SNOVA_III_K", 38, 4, 4, 8, 7, true);

	public static readonly SnovaParameters SNOVA_III_B = new SnovaParameters("SNOVA_III_B", 38, 5, 4, 6, 7, true);

	public static readonly SnovaParameters SNOVA_III_S = new SnovaParameters("SNOVA_III_S", 38, 6, 4, 5, 7, true);

	public static readonly SnovaParameters SNOVA_V_K = new SnovaParameters("SNOVA_V_K", 40, 4, 5, 8, 6, true);

	public static readonly SnovaParameters SNOVA_V_B = new SnovaParameters("SNOVA_V_B", 40, 5, 5, 6, 6, true);

	public static readonly SnovaParameters SNOVA_V_S = new SnovaParameters("SNOVA_V_S", 40, 6, 5, 5, 6, true);

	// AES-128-CTR public-key expansion
	public static readonly SnovaParameters SNOVA_I_K_AES = new SnovaParameters("SNOVA_I_K_AES", 29, 3, 4, 8, 5, false);

	public static readonly SnovaParameters SNOVA_I_B_AES = new SnovaParameters("SNOVA_I_B_AES", 27, 4, 4, 6, 5, false);

	public static readonly SnovaParameters SNOVA_I_S_AES = new SnovaParameters("SNOVA_I_S_AES", 27, 5, 4, 4, 5, false);

	public static readonly SnovaParameters SNOVA_III_K_AES = new SnovaParameters("SNOVA_III_K_AES", 38, 4, 4, 8, 7, false);

	public static readonly SnovaParameters SNOVA_III_B_AES = new SnovaParameters("SNOVA_III_B_AES", 38, 5, 4, 6, 7, false);

	public static readonly SnovaParameters SNOVA_III_S_AES = new SnovaParameters("SNOVA_III_S_AES", 38, 6, 4, 5, 7, false);

	public static readonly SnovaParameters SNOVA_V_K_AES = new SnovaParameters("SNOVA_V_K_AES", 40, 4, 5, 8, 6, false);

	public static readonly SnovaParameters SNOVA_V_B_AES = new SnovaParameters("SNOVA_V_B_AES", 40, 5, 5, 6, 6, false);

	public static readonly SnovaParameters SNOVA_V_S_AES = new SnovaParameters("SNOVA_V_S_AES", 40, 6, 5, 5, 6, false);

	private readonly string name;

	private readonly int v;

	private readonly int o;

	private readonly int l;

	private readonly int r;

	private readonly int m1;

	private readonly int lsq;

	private readonly int alpha;

	private readonly bool pkExpandShake;

	private SnovaParameters(string name, int v, int o, int l, int r, int m1, bool pkExpandShake) {
		this.name = name;
		this.v = v;
		this.o = o;
		this.l = l;
		this.r = r;
		this.m1 = m1;
		this.lsq = l * l;
		this.alpha = l * r + 2 * r;
		this.pkExpandShake = pkExpandShake;
	}

	public virtual string GetName() {
		return name;
	}

	/*
	 * Return the number of vinegar variables, v.
	 */
	public virtual int GetV() {
		return v;
	}

	/*
	 * Return the number of oil variables, o.
	 */
	public virtual int GetO() {
		return o;
	}

	/*
	 * Return the row count of a variable, l, which is also the rank of the central map's blocks.
	 */
	public virtual int GetL() {
		return l;
	}

	/*
	 * Return the column count of a variable, r, which is also the whipping dimension.
	 */
	public virtual int GetR() {
		return r;
	}

	/*
	 * Return the number of public matrices, m1.
	 */
	public virtual int GetM1() {
		return m1;
	}

	/*
	 * Return the number of equations, m2 = o * l * r, which is also the length of the signed hash
	 * in GF(16) elements.
	 */
	public virtual int GetM2() {
		return o * l * r;
	}

	public virtual bool IsPkExpandShake() {
		return pkExpandShake;
	}

	/*
	 * Return o, the number of oil variables.
	 *
	 * @deprecated use {@link #getO()}, which returns the same value. Round 3 counts its public
	 * matrices as m1, see {@link #getM1()}, and its equations as m2, see {@link #getM2()}.
	 */
	public virtual int GetM() {
		return o;
	}

	/*
	 * Return the number of terms of the whipped central map, l * r + 2 * r.
	 */
	public virtual int GetAlpha() {
		return alpha;
	}

	public virtual int GetPublicKeyLength() {
		return SnovaKeyPairGenerator.publicSeedLength + ((m1 * o * o * lsq + 1) >>> 1);
	}

	/*
	 * The length of a private key, which is the same for every parameter set: the public seed,
	 * the private seed and a hash of the public key.
	 */
	public virtual int GetPrivateKeyLength() {
		return SnovaKeyPairGenerator.publicSeedLength + SnovaKeyPairGenerator.privateSeedLength + SnovaKeyPairGenerator.publicKeyHashLength;
	}

	public virtual int GetN() {
		return v + o;
	}

	public virtual int GetLsq() {
		return lsq;
	}

	public virtual int GetSaltLength() {
		return 16;
	}

	internal virtual int GetSignatureLength() {
		return ((GetN() * l * r + 1) >>> 1) + GetSaltLength();
	}
}
