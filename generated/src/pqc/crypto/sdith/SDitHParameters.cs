namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;

/// <summary>SDitH parameter set descriptor.</summary>
/// <remarks>
/// <para>
/// SDitH (Syndrome-Decoding-in-the-Head) has 24 NIST-submitted variants formed
/// from the cross of:
/// </para><list type="bullet">
///   <item><description>MPC structure: Hypercube or Threshold,</description></item>
///   <item><description>NIST category: 1, 3, or 5,</description></item>
///   <item><description>Field: GF(256) or P251.</description></item>
/// </list>
/// The current Bouncy Castle port wires up the Hypercube / Category 1 /
/// GF(256) variant matching the shipped reference KAT vectors. Additional
/// variants can be added by populating new <c>public static final</c>
/// constants here and adding the corresponding precomputed tables to
/// <see cref="SDitHPrecomputed"/>.
/// <para>
/// The numeric fields follow the reference param.h convention:
/// </para><list type="bullet">
///   <item><description><c>m</c>: code length,</description></item>
///   <item><description><c>k</c>: code dimension,</description></item>
///   <item><description><c>w</c>: Hamming weight bound on the SD solution,</description></item>
///   <item><description><c>d</c>: splitting factor (number of twists),</description></item>
///   <item><description><c>t</c>: number of MPC evaluation points per iteration,</description></item>
///   <item><description><c>tau</c>: number of parallel MPC repetitions,</description></item>
///   <item><description><c>dimD</c>: hypercube dimension (2^D leaf parties),</description></item>
///   <item><description><c>seedSize</c>, <c>rhoSize</c>, <c>saltSize</c>,
///       <c>commitSize</c>, <c>hashSize</c>: in bytes,</description></item>
///   <item><description><c>fpointSize</c>: extension-field byte width (3 or 4),</description></item>
///   <item><description><c>hashBits</c>: SHA3 variant used for commitments and Fiat-Shamir,</description></item>
///   <item><description><c>xofBits</c>: SHAKE variant used as XOF.</description></item>
/// </list>
/// </remarks>
public partial class SDitHParameters {
	public const int VariantHypercube = 0;

	public const int VariantThreshold = 1;

	public const int FieldGf256 = 0;

	public const int FieldP251 = 1;

	public static readonly SDitHParameters sdith_hypercube_cat1_gf256 = new SDitHParameters("sdith-hypercube-cat1-gf256", VariantHypercube, FieldGf256, 1, 242, 126, 87, 1, 3, 17, 8, 16, 16, 32, 32, 32, 4, 256, 128);

	public static readonly SDitHParameters sdith_hypercube_cat3_gf256 = new SDitHParameters("sdith-hypercube-cat3-gf256", VariantHypercube, FieldGf256, 3, 376, 220, 114, 2, 3, 26, 8, 24, 24, 48, 48, 48, 4, 384, 256);

	public static readonly SDitHParameters sdith_hypercube_cat5_gf256 = new SDitHParameters("sdith-hypercube-cat5-gf256", VariantHypercube, FieldGf256, 5, 494, 282, 156, 2, 4, 34, 8, 32, 32, 64, 64, 64, 4, 512, 256);

	public static readonly SDitHParameters sdith_hypercube_cat1_p251 = new SDitHParameters("sdith-hypercube-cat1-p251", VariantHypercube, FieldP251, 1, 242, 126, 87, 1, 3, 17, 8, 16, 16, 32, 32, 32, 4, 256, 128);

	public static readonly SDitHParameters sdith_hypercube_cat3_p251 = new SDitHParameters("sdith-hypercube-cat3-p251", VariantHypercube, FieldP251, 3, 376, 220, 114, 2, 3, 26, 8, 24, 24, 48, 48, 48, 4, 384, 256);

	public static readonly SDitHParameters sdith_hypercube_cat5_p251 = new SDitHParameters("sdith-hypercube-cat5-p251", VariantHypercube, FieldP251, 5, 494, 282, 156, 2, 4, 34, 8, 32, 32, 64, 64, 64, 4, 512, 256);

	public static readonly SDitHParameters sdith_threshold_cat1_gf256 = new SDitHParameters("sdith-threshold-cat1-gf256", VariantThreshold, FieldGf256, 1, 242, 126, 87, 1, 7, 6, 8, 16, 16, 32, 32, 32, 4, 256, 128, 3, 19);

	public static readonly SDitHParameters sdith_threshold_cat3_gf256 = new SDitHParameters("sdith-threshold-cat3-gf256", VariantThreshold, FieldGf256, 3, 376, 220, 114, 2, 10, 9, 8, 24, 24, 48, 48, 48, 4, 384, 256, 3, 19);

	public static readonly SDitHParameters sdith_threshold_cat5_gf256 = new SDitHParameters("sdith-threshold-cat5-gf256", VariantThreshold, FieldGf256, 5, 494, 282, 156, 2, 13, 12, 8, 32, 32, 64, 64, 64, 4, 512, 256, 3, 19);

	public static readonly SDitHParameters sdith_threshold_cat1_p251 = new SDitHParameters("sdith-threshold-cat1-p251", VariantThreshold, FieldP251, 1, 242, 126, 87, 1, 7, 6, 8, 16, 16, 32, 32, 32, 4, 256, 128, 3, 19);

	public static readonly SDitHParameters sdith_threshold_cat3_p251 = new SDitHParameters("sdith-threshold-cat3-p251", VariantThreshold, FieldP251, 3, 376, 220, 114, 2, 10, 9, 8, 24, 24, 48, 48, 48, 4, 384, 256, 3, 19);

	public static readonly SDitHParameters sdith_threshold_cat5_p251 = new SDitHParameters("sdith-threshold-cat5-p251", VariantThreshold, FieldP251, 5, 494, 282, 156, 2, 13, 12, 8, 32, 32, 64, 64, 64, 4, 512, 256, 3, 19);

	private readonly string name;

	private readonly int variant;

	private readonly int @field;

	private readonly int category;

	private readonly int m;

	private readonly int k;

	private readonly int w;

	private readonly int d;

	private readonly int t;

	private readonly int tau;

	private readonly int dimD;

	private readonly int seedSize;

	private readonly int rhoSize;

	private readonly int saltSize;

	private readonly int commitSize;

	private readonly int hashSize;

	private readonly int fpointSize;

	private readonly int hashBits;

	private readonly int xofBits;

	/// <summary>Threshold-only parameters. Zero for hypercube variants.</summary>
	/// <remarks>
	/// <list type="bullet">
	///   <item><description><c>nbRevealed</c>: number of parties revealed per execution (degree
	///       of the secret-sharing polynomial used by the Threshold MPCitH).</description></item>
	///   <item><description><c>treeMaxOpenLeaves</c>: upper bound on the number of Merkle
	///       authentication-path nodes per execution.</description></item>
	/// </list>
	/// </remarks>
	private readonly int nbRevealed;

	private readonly int treeMaxOpenLeaves;

	private SDitHParameters(string name, int variant, int @field, int category, int m, int k, int w, int d, int t, int tau, int dimD, int seedSize, int rhoSize, int saltSize, int commitSize, int hashSize, int fpointSize, int hashBits, int xofBits) : this(name, variant, @field, category, m, k, w, d, t, tau, dimD, seedSize, rhoSize, saltSize, commitSize, hashSize, fpointSize, hashBits, xofBits, 0, 0) {
	}

	private SDitHParameters(string name, int variant, int @field, int category, int m, int k, int w, int d, int t, int tau, int dimD, int seedSize, int rhoSize, int saltSize, int commitSize, int hashSize, int fpointSize, int hashBits, int xofBits, int nbRevealed, int treeMaxOpenLeaves) {
		this.name = name;
		this.variant = variant;
		this.@field = @field;
		this.category = category;
		this.m = m;
		this.k = k;
		this.w = w;
		this.d = d;
		this.t = t;
		this.tau = tau;
		this.dimD = dimD;
		this.seedSize = seedSize;
		this.rhoSize = rhoSize;
		this.saltSize = saltSize;
		this.commitSize = commitSize;
		this.hashSize = hashSize;
		this.fpointSize = fpointSize;
		this.hashBits = hashBits;
		this.xofBits = xofBits;
		this.nbRevealed = nbRevealed;
		this.treeMaxOpenLeaves = treeMaxOpenLeaves;
	}

	/// <summary>
	/// Threshold variant: number of revealed parties per execution. Zero for
	/// hypercube variants.
	/// </summary>
	public virtual int NbRevealed {
		get {
			return nbRevealed;
		}
	}

	/// <summary>
	/// Threshold variant: upper bound on Merkle authentication-path nodes per
	/// execution. Zero for hypercube variants.
	/// </summary>
	public virtual int TreeMaxOpenLeaves {
		get {
			return treeMaxOpenLeaves;
		}
	}

	/// <summary>
	/// Threshold variant: number of MPC parties. For GF(256) this is 256
	/// (<c>1 &lt;&lt; dimD</c>); for GF(p251) it is 251 (= the prime field size).
	/// The Merkle tree always has <c>1 &lt;&lt; dimD</c> max capacity but only
	/// <c>getNbParties()</c> leaves are populated for the p251 variants.
	/// </summary>
	public virtual int NbParties {
		get {
			return @field == FieldP251 ? 251 : (1 << dimD);
		}
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int Variant {
		get {
			return variant;
		}
	}

	public virtual int Field {
		get {
			return @field;
		}
	}

	public virtual int Category {
		get {
			return category;
		}
	}

	public virtual int M {
		get {
			return m;
		}
	}

	public virtual int K {
		get {
			return k;
		}
	}

	public virtual int W {
		get {
			return w;
		}
	}

	public virtual int D {
		get {
			return d;
		}
	}

	public virtual int T {
		get {
			return t;
		}
	}

	public virtual int Tau {
		get {
			return tau;
		}
	}

	public virtual int DimD {
		get {
			return dimD;
		}
	}

	public virtual int SeedSize {
		get {
			return seedSize;
		}
	}

	public virtual int RhoSize {
		get {
			return rhoSize;
		}
	}

	public virtual int SaltSize {
		get {
			return saltSize;
		}
	}

	public virtual int CommitSize {
		get {
			return commitSize;
		}
	}

	public virtual int HashSize {
		get {
			return hashSize;
		}
	}

	public virtual int FpointSize {
		get {
			return fpointSize;
		}
	}

	public virtual int HashBits {
		get {
			return hashBits;
		}
	}

	public virtual int XofBits {
		get {
			return xofBits;
		}
	}

	public virtual int Wd {
		get {
			return w / d;
		}
	}

	public virtual int YSize {
		get {
			return m - k;
		}
	}

	public virtual int HaNSlice {
		get {
			return (YSize + 127) / 128;
		}
	}

	public virtual int Md {
		get {
			return m / d;
		}
	}

	public virtual int FpointMask {
		get {
			if (fpointSize >= 4) {
				return -1;
			}
			return (1 << (fpointSize * 8)) - 1;
		}
	}
}
