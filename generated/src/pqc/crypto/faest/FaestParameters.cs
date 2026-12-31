namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>FAEST parameter sets per the v2.0 algorithm specification.</summary>
/// <remarks>
/// <para>
/// Twelve instances are exposed, one per parameter set, mirroring the
/// <c>faest_paramid_t</c> enumeration in the reference implementation's
/// <c>instances.h</c>. Numeric values come from the per-parameter macros in
/// <c>build/parameters.h</c> of the reference build (auto-generated from the
/// spec). The "derived" fields (<c>k</c>, <c>tau0</c>, <c>tau1</c>, <c>L</c>)
/// are computed from <c>lambda</c>, <c>tau</c>, <c>wGrind</c> per the
/// formulae in <c>instances.c</c>.
/// </para><para>
/// Reference upstream: <c>faest-sign/faest-ref</c>.</para>
/// </remarks>
public sealed partial class FaestParameters {
	// ----- Base FAEST (AES one-way function) -----
	/// <summary>FAEST-128s: lambda=128, small-signature trade-off. Signature 4506 bytes.</summary>
	public static readonly FaestParameters faest_128s = new FaestParameters("faest_128s", false, 128, 11, 7, 102, 1280, 4, 40, 10, 160, 448, 832, 321, 1, 16, 16, 32, 32, 4506);

	/// <summary>FAEST-128f: lambda=128, fast-signing trade-off. Signature 5924 bytes.</summary>
	public static readonly FaestParameters faest_128f = new FaestParameters("faest_128f", false, 128, 16, 8, 110, 1280, 4, 40, 10, 160, 448, 832, 321, 1, 16, 16, 32, 32, 5924);

	/// <summary>FAEST-192s: lambda=192, small-signature trade-off. Signature 11260 bytes.</summary>
	public static readonly FaestParameters faest_192s = new FaestParameters("faest_192s", false, 192, 16, 12, 162, 2496, 4, 32, 12, 192, 448, 1024, 641, 2, 16, 32, 48, 40, 11260);

	/// <summary>FAEST-192f: lambda=192, fast-signing trade-off. Signature 14948 bytes.</summary>
	public static readonly FaestParameters faest_192f = new FaestParameters("faest_192f", false, 192, 24, 8, 163, 2496, 4, 32, 12, 192, 448, 1024, 641, 2, 16, 32, 48, 40, 14948);

	/// <summary>FAEST-256s: lambda=256, small-signature trade-off. Signature 20696 bytes.</summary>
	public static readonly FaestParameters faest_256s = new FaestParameters("faest_256s", false, 256, 22, 6, 245, 3104, 4, 52, 14, 224, 672, 1216, 777, 2, 16, 32, 48, 48, 20696);

	/// <summary>FAEST-256f: lambda=256, fast-signing trade-off. Signature 26548 bytes.</summary>
	public static readonly FaestParameters faest_256f = new FaestParameters("faest_256f", false, 256, 32, 8, 246, 3104, 4, 52, 14, 224, 672, 1216, 777, 2, 16, 32, 48, 48, 26548);

	// ----- FAEST-EM (Even-Mansour one-way function) -----
	/// <summary>FAEST-EM-128s: lambda=128, EM mode, small-signature trade-off. Signature 3906 bytes.</summary>
	public static readonly FaestParameters faest_em_128s = new FaestParameters("faest_em_128s", true, 128, 11, 7, 103, 960, 4, 0, 10, 160, 128, 832, 241, 1, 16, 16, 32, 32, 3906);

	/// <summary>FAEST-EM-128f: lambda=128, EM mode, fast-signing trade-off. Signature 5060 bytes.</summary>
	public static readonly FaestParameters faest_em_128f = new FaestParameters("faest_em_128f", true, 128, 16, 8, 112, 960, 4, 0, 10, 160, 128, 832, 241, 1, 16, 16, 32, 32, 5060);

	/// <summary>FAEST-EM-192s: lambda=192, EM mode, small-signature trade-off. Signature 9340 bytes.</summary>
	public static readonly FaestParameters faest_em_192s = new FaestParameters("faest_em_192s", true, 192, 16, 8, 162, 1728, 6, 0, 12, 288, 192, 1536, 433, 1, 24, 24, 48, 48, 9340);

	/// <summary>FAEST-EM-192f: lambda=192, EM mode, fast-signing trade-off. Signature 12380 bytes.</summary>
	public static readonly FaestParameters faest_em_192f = new FaestParameters("faest_em_192f", true, 192, 24, 8, 176, 1728, 6, 0, 12, 288, 192, 1536, 433, 1, 24, 24, 48, 48, 12380);

	/// <summary>FAEST-EM-256s: lambda=256, EM mode, small-signature trade-off. Signature 17984 bytes.</summary>
	public static readonly FaestParameters faest_em_256s = new FaestParameters("faest_em_256s", true, 256, 22, 6, 218, 2688, 8, 0, 14, 448, 256, 2432, 673, 1, 32, 32, 64, 64, 17984);

	/// <summary>FAEST-EM-256f: lambda=256, EM mode, fast-signing trade-off. Signature 23476 bytes.</summary>
	public static readonly FaestParameters faest_em_256f = new FaestParameters("faest_em_256f", true, 256, 32, 8, 234, 2688, 8, 0, 14, 448, 256, 2432, 673, 1, 32, 32, 64, 64, 23476);

	// ----- Spec-mandated invariants -----
	/// <summary>Max length of a witness, mirrors MAX_LAMBDA in instances.h.</summary>
	public const int MaxLambda = 256;

	/// <summary>Max VOLE repetitions, mirrors MAX_TAU.</summary>
	public const int MaxTau = 32;

	/// <summary>Universal-hash output width in bytes, mirrors UNIVERSAL_HASH_B.</summary>
	public const int UniversalHashB = 2;

	/// <summary>IV size in bytes for randomness expansion.</summary>
	public const int IvSize = 16;

	// ----- Instance state -----
	private readonly string name;

	private readonly bool em;

	// Main parameters (faest_param_t.lambda..ell)
	private readonly int lambda;

	private readonly int tau;

	private readonly int wGrind;

	private readonly int tOpen;

	private readonly int ell;

	// Derived (computed in the constructor below, mirroring instances.c CALC_*)
	private readonly int k;

	private readonly int tau0;

	private readonly int tau1;

	private readonly int L;

	// OWF parameters
	private readonly int Nst;

	private readonly int Ske;

	private readonly int R;

	private readonly int Senc;

	private readonly int Lke;

	private readonly int Lenc;

	private readonly int C;

	// Additional parameters
	private readonly int beta;

	private readonly int owfInputSize;

	private readonly int owfOutputSize;

	private readonly int pkSize;

	private readonly int skSize;

	private readonly int sigSize;

	private FaestParameters(string name, bool em, int lambda, int tau, int wGrind, int tOpen, int ell, int Nst, int Ske, int R, int Senc, int Lke, int Lenc, int C, int beta, int owfInputSize, int owfOutputSize, int pkSize, int skSize, int sigSize) {
		this.name = name;
		this.em = em;
		this.lambda = lambda;
		this.tau = tau;
		this.wGrind = wGrind;
		this.tOpen = tOpen;
		this.ell = ell;
		// faest-ref instances.c:
		//   tau1 = (lambda - w_grind) % tau
		//   tau0 = tau - tau1
		//   k    = ((lambda - w_grind) / tau) + 1
		//   L    = tau1 * (1<<k) + tau0 * (1<<(k-1))
		this.tau1 = (lambda - wGrind) % tau;
		this.tau0 = tau - this.tau1;
		this.k = ((lambda - wGrind) / tau) + 1;
		this.L = this.tau1 * (1 << this.k) + this.tau0 * (1 << (this.k - 1));
		this.Nst = Nst;
		this.Ske = Ske;
		this.R = R;
		this.Senc = Senc;
		this.Lke = Lke;
		this.Lenc = Lenc;
		this.C = C;
		this.beta = beta;
		this.owfInputSize = owfInputSize;
		this.owfOutputSize = owfOutputSize;
		this.pkSize = pkSize;
		this.skSize = skSize;
		this.sigSize = sigSize;
	}

	/// <summary>Return the parameter set whose <see cref="FaestParameters.Name"/> matches, or null.</summary>
	public static FaestParameters ByName(string name) {
		FaestParameters[] all = new FaestParameters[] { faest_128s, faest_128f, faest_192s, faest_192f, faest_256s, faest_256f, faest_em_128s, faest_em_128f, faest_em_192s, faest_em_192f, faest_em_256s, faest_em_256f };
		for (int i = 0; i != all.Length; i++) {
			if (all[i].name.Equals(name)) {
				return all[i];
			}
		}
		return null;
	}

	public string Name {
		get {
			return name;
		}
	}

	public bool IsEm {
		get {
			return em;
		}
	}

	public int Lambda {
		get {
			return lambda;
		}
	}

	public int LambdaBytes {
		get {
			return lambda / 8;
		}
	}

	public int Tau {
		get {
			return tau;
		}
	}

	public int WGrind {
		get {
			return wGrind;
		}
	}

	public int Ell {
		get {
			return ell;
		}
	}

	public int K {
		get {
			return k;
		}
	}

	public int Tau0 {
		get {
			return tau0;
		}
	}

	public int Tau1 {
		get {
			return tau1;
		}
	}

	public int GetL() {
		return L;
	}

	public int GetSke() {
		return Ske;
	}

	public int OwfInputSize {
		get {
			return owfInputSize;
		}
	}

	public int OwfOutputSize {
		get {
			return owfOutputSize;
		}
	}

	public int PkSize {
		get {
			return pkSize;
		}
	}

	public int SkSize {
		get {
			return skSize;
		}
	}

	public int SigSize {
		get {
			return sigSize;
		}
	}

	// Spec-internal dimensions used only by the in-package constraint system.
	internal int GetTOpen() {
		return tOpen;
	}

	internal int GetNst() {
		return Nst;
	}

	internal int GetR() {
		return R;
	}

	internal int GetSenc() {
		return Senc;
	}

	internal int GetLke() {
		return Lke;
	}

	internal int GetLenc() {
		return Lenc;
	}

	internal int GetC() {
		return C;
	}

	internal int GetBeta() {
		return beta;
	}
}
