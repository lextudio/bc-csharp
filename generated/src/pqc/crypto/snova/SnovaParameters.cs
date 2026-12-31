namespace Org.BouncyCastle.Pqc.Crypto.Snova;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Parameter sets for SNOVA, as specified for round 3 of the NIST additional digital signatures
/// process (SNOVA v3.0).
/// </summary>
/// <remarks>
/// A set is the tuple (v, o, q, l, r, m1, m2): v vinegar and o oil variables, each an l x r matrix
/// over GF(q), with q = 16 here; m1 public matrices; and m2 = o * l * r equations. The nine sets
/// are those of Table 5 of the specification, named for their security category (I, III, V) and
/// their emphasis: K for a small public key, B for a balance of key and signature size, S for a
/// small signature. Each set comes with the public key expanded either by SHAKE128 (the default,
/// unsuffixed name) or by AES-128-CTR (the <c>_AES</c> name).
/// </remarks>
public partial class SnovaParameters {
	// SHAKE128 public-key expansion
	public static readonly SnovaParameters SnovaIK = new SnovaParameters("SNOVA_I_K", 29, 3, 4, 8, 5, true);

	public static readonly SnovaParameters SnovaIB = new SnovaParameters("SNOVA_I_B", 27, 4, 4, 6, 5, true);

	public static readonly SnovaParameters SnovaIS = new SnovaParameters("SNOVA_I_S", 27, 5, 4, 4, 5, true);

	public static readonly SnovaParameters SnovaIiiK = new SnovaParameters("SNOVA_III_K", 38, 4, 4, 8, 7, true);

	public static readonly SnovaParameters SnovaIiiB = new SnovaParameters("SNOVA_III_B", 38, 5, 4, 6, 7, true);

	public static readonly SnovaParameters SnovaIiiS = new SnovaParameters("SNOVA_III_S", 38, 6, 4, 5, 7, true);

	public static readonly SnovaParameters SnovaVK = new SnovaParameters("SNOVA_V_K", 40, 4, 5, 8, 6, true);

	public static readonly SnovaParameters SnovaVB = new SnovaParameters("SNOVA_V_B", 40, 5, 5, 6, 6, true);

	public static readonly SnovaParameters SnovaVS = new SnovaParameters("SNOVA_V_S", 40, 6, 5, 5, 6, true);

	// AES-128-CTR public-key expansion
	public static readonly SnovaParameters SnovaIKAes = new SnovaParameters("SNOVA_I_K_AES", 29, 3, 4, 8, 5, false);

	public static readonly SnovaParameters SnovaIBAes = new SnovaParameters("SNOVA_I_B_AES", 27, 4, 4, 6, 5, false);

	public static readonly SnovaParameters SnovaISAes = new SnovaParameters("SNOVA_I_S_AES", 27, 5, 4, 4, 5, false);

	public static readonly SnovaParameters SnovaIiiKAes = new SnovaParameters("SNOVA_III_K_AES", 38, 4, 4, 8, 7, false);

	public static readonly SnovaParameters SnovaIiiBAes = new SnovaParameters("SNOVA_III_B_AES", 38, 5, 4, 6, 7, false);

	public static readonly SnovaParameters SnovaIiiSAes = new SnovaParameters("SNOVA_III_S_AES", 38, 6, 4, 5, 7, false);

	public static readonly SnovaParameters SnovaVKAes = new SnovaParameters("SNOVA_V_K_AES", 40, 4, 5, 8, 6, false);

	public static readonly SnovaParameters SnovaVBAes = new SnovaParameters("SNOVA_V_B_AES", 40, 5, 5, 6, 6, false);

	public static readonly SnovaParameters SnovaVSAes = new SnovaParameters("SNOVA_V_S_AES", 40, 6, 5, 5, 6, false);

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

	public virtual string Name {
		get {
			return name;
		}
	}

	/// <summary>Return the number of vinegar variables, v.</summary>
	public virtual int V {
		get {
			return v;
		}
	}

	/// <summary>Return the number of oil variables, o.</summary>
	public virtual int O {
		get {
			return o;
		}
	}

	/// <summary>Return the row count of a variable, l, which is also the rank of the central map's blocks.</summary>
	public virtual int L {
		get {
			return l;
		}
	}

	/// <summary>Return the column count of a variable, r, which is also the whipping dimension.</summary>
	public virtual int R {
		get {
			return r;
		}
	}

	/// <summary>Return the number of public matrices, m1.</summary>
	public virtual int M1 {
		get {
			return m1;
		}
	}

	/// <summary>
	/// Return the number of equations, m2 = o * l * r, which is also the length of the signed hash
	/// in GF(16) elements.
	/// </summary>
	public virtual int M2 {
		get {
			return o * l * r;
		}
	}

	public virtual bool IsPkExpandShake {
		get {
			return pkExpandShake;
		}
	}

	/// <summary>Return o, the number of oil variables.</summary>
	/// <remarks>
	/// Deprecated. use <see cref="SnovaParameters.O"/>, which returns the same value. Round 3 counts its public
	/// matrices as m1, see <see cref="SnovaParameters.M1"/>, and its equations as m2, see <see cref="SnovaParameters.M2"/>.
	/// </remarks>
	public virtual int M {
		get {
			return o;
		}
	}

	/// <summary>Return the number of terms of the whipped central map, l * r + 2 * r.</summary>
	public virtual int Alpha {
		get {
			return alpha;
		}
	}

	public virtual int PublicKeyLength {
		get {
			return SnovaKeyPairGenerator.publicSeedLength + ((m1 * o * o * lsq + 1) >>> 1);
		}
	}

	/// <summary>
	/// The length of a private key, which is the same for every parameter set: the public seed,
	/// the private seed and a hash of the public key.
	/// </summary>
	public virtual int PrivateKeyLength {
		get {
			return SnovaKeyPairGenerator.publicSeedLength + SnovaKeyPairGenerator.privateSeedLength + SnovaKeyPairGenerator.publicKeyHashLength;
		}
	}

	public virtual int N {
		get {
			return v + o;
		}
	}

	public virtual int Lsq {
		get {
			return lsq;
		}
	}

	public virtual int SaltLength {
		get {
			return 16;
		}
	}

	internal virtual int GetSignatureLength() {
		return ((N * l * r + 1) >>> 1) + SaltLength;
	}
}
