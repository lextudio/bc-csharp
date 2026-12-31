namespace Org.BouncyCastle.Pqc.Crypto.Qruov;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Parameter sets for the QR-UOV multivariate signature scheme (NIST PQC additional
/// signatures Round 2 submission).
/// </summary>
/// <remarks>
/// <para>
/// QR-UOV is a quotient-ring UOV variant operating over a small prime field
/// F_q with q in {7, 31, 127}, a quotient ring extension F_q^L = F_q[X]/f(X) for
/// a small irreducible f(X) = x^L - fc * x^fe - fc0, and dimensions (v, m).
/// </para><para>
/// The <c>qruov_*_shake</c> constants use SHAKE as the pseudo-random generator
/// (matching the <c>kat_shake</c> test vectors); the <c>qruov_*_aes</c> constants
/// use AES-CTR (matching the <c>kat_aes</c> test vectors). Algorithm output is
/// otherwise identical apart from the PRG-driven expansions.</para>
/// </remarks>
public partial class QruovParameters {
	public const int PrgAes = 0;

	public const int PrgShake = 1;

	// ---- SHAKE-PRG variants ----
	public static readonly QruovParameters qruov_1_q127_L3_v156_m54_shake = new QruovParameters("qruov1q127L3v156m54-shake", 1, 127, 3, 156, 54, 1, 1, 1, 4267, 2916, 192, 82, PrgShake);

	public static readonly QruovParameters qruov_1_q31_L3_v165_m60_shake = new QruovParameters("qruov1q31L3v165m60-shake", 1, 31, 3, 165, 60, 1, 1, 1, 4959, 3571, 226, 104, PrgShake);

	public static readonly QruovParameters qruov_1_q31_L10_v600_m70_shake = new QruovParameters("qruov1q31L10v600m70-shake", 1, 31, 10, 600, 70, 5, 3, 1, 19242, 4518, 704, 116, PrgShake);

	public static readonly QruovParameters qruov_1_q7_L10_v740_m100_shake = new QruovParameters("qruov1q7L10v740m100-shake", 1, 7, 10, 740, 100, 2, 1, 1, 32629, 8947, 1024, 201, PrgShake);

	public static readonly QruovParameters qruov_3_q127_L3_v228_m78_shake = new QruovParameters("qruov3q127L3v228m78-shake", 3, 127, 3, 228, 78, 1, 1, 1, 9020, 6123, 283, 120, PrgShake);

	public static readonly QruovParameters qruov_3_q31_L3_v246_m87_shake = new QruovParameters("qruov3q31L3v246m87-shake", 3, 31, 3, 246, 87, 1, 1, 1, 10878, 7655, 338, 154, PrgShake);

	public static readonly QruovParameters qruov_3_q31_L10_v890_m100_shake = new QruovParameters("qruov3q31L10v890m100-shake", 3, 31, 10, 890, 100, 5, 3, 1, 41974, 9507, 1046, 169, PrgShake);

	public static readonly QruovParameters qruov_3_q7_L10_v1100_m140_shake = new QruovParameters("qruov3q7L10v1100m140-shake", 3, 7, 10, 1100, 140, 2, 1, 1, 71432, 18461, 1526, 289, PrgShake);

	public static readonly QruovParameters qruov_5_q127_L3_v306_m105_shake = new QruovParameters("qruov5q127L3v306m105-shake", 5, 127, 3, 306, 105, 1, 1, 1, 16144, 11018, 380, 162, PrgShake);

	public static readonly QruovParameters qruov_5_q31_L3_v324_m114_shake = new QruovParameters("qruov5q31L3v324m114-shake", 5, 31, 3, 324, 114, 1, 1, 1, 18738, 13145, 447, 203, PrgShake);

	public static readonly QruovParameters qruov_5_q31_L10_v1120_m120_shake = new QruovParameters("qruov5q31L10v1120m120-shake", 5, 31, 10, 1120, 120, 5, 3, 1, 66236, 14326, 1324, 210, PrgShake);

	public static readonly QruovParameters qruov_5_q7_L10_v1490_m190_shake = new QruovParameters("qruov5q7L10v1490m190-shake", 5, 7, 10, 1490, 190, 2, 1, 1, 130305, 33694, 2065, 391, PrgShake);

	// ---- AES-CTR-PRG variants ----
	public static readonly QruovParameters qruov_1_q127_L3_v156_m54_aes = new QruovParameters("qruov1q127L3v156m54-aes", 1, 127, 3, 156, 54, 1, 1, 1, 4267, 2916, 192, 82, PrgAes);

	public static readonly QruovParameters qruov_1_q31_L3_v165_m60_aes = new QruovParameters("qruov1q31L3v165m60-aes", 1, 31, 3, 165, 60, 1, 1, 1, 4959, 3571, 226, 104, PrgAes);

	public static readonly QruovParameters qruov_1_q31_L10_v600_m70_aes = new QruovParameters("qruov1q31L10v600m70-aes", 1, 31, 10, 600, 70, 5, 3, 1, 19242, 4518, 704, 116, PrgAes);

	public static readonly QruovParameters qruov_1_q7_L10_v740_m100_aes = new QruovParameters("qruov1q7L10v740m100-aes", 1, 7, 10, 740, 100, 2, 1, 1, 32629, 8947, 1024, 201, PrgAes);

	public static readonly QruovParameters qruov_3_q127_L3_v228_m78_aes = new QruovParameters("qruov3q127L3v228m78-aes", 3, 127, 3, 228, 78, 1, 1, 1, 9020, 6123, 283, 120, PrgAes);

	public static readonly QruovParameters qruov_3_q31_L3_v246_m87_aes = new QruovParameters("qruov3q31L3v246m87-aes", 3, 31, 3, 246, 87, 1, 1, 1, 10878, 7655, 338, 154, PrgAes);

	public static readonly QruovParameters qruov_3_q31_L10_v890_m100_aes = new QruovParameters("qruov3q31L10v890m100-aes", 3, 31, 10, 890, 100, 5, 3, 1, 41974, 9507, 1046, 169, PrgAes);

	public static readonly QruovParameters qruov_3_q7_L10_v1100_m140_aes = new QruovParameters("qruov3q7L10v1100m140-aes", 3, 7, 10, 1100, 140, 2, 1, 1, 71432, 18461, 1526, 289, PrgAes);

	public static readonly QruovParameters qruov_5_q127_L3_v306_m105_aes = new QruovParameters("qruov5q127L3v306m105-aes", 5, 127, 3, 306, 105, 1, 1, 1, 16144, 11018, 380, 162, PrgAes);

	public static readonly QruovParameters qruov_5_q31_L3_v324_m114_aes = new QruovParameters("qruov5q31L3v324m114-aes", 5, 31, 3, 324, 114, 1, 1, 1, 18738, 13145, 447, 203, PrgAes);

	public static readonly QruovParameters qruov_5_q31_L10_v1120_m120_aes = new QruovParameters("qruov5q31L10v1120m120-aes", 5, 31, 10, 1120, 120, 5, 3, 1, 66236, 14326, 1324, 210, PrgAes);

	public static readonly QruovParameters qruov_5_q7_L10_v1490_m190_aes = new QruovParameters("qruov5q7L10v1490m190-aes", 5, 7, 10, 1490, 190, 2, 1, 1, 130305, 33694, 2065, 391, PrgAes);

	private readonly string name;

	private readonly int cat;

	private readonly int q;

	private readonly int L;

	private readonly int v;

	private readonly int m;

	private readonly int fc;

	private readonly int fe;

	private readonly int fc0;

	private readonly int tau1;

	private readonly int tau2;

	private readonly int tau3;

	private readonly int tau4;

	private readonly int prgType;

	private readonly int ceilLog2Q;

	private readonly int seedLen;

	private readonly int saltLen;

	private readonly int muLen = 64;

	private readonly int V;

	private readonly int M;

	private readonly int N;

	private readonly int pkBytes;

	private readonly int skBytes;

	private readonly int sigBytes;

	private QruovParameters(string name, int cat, int q, int L, int v, int m, int fc, int fe, int fc0, int tau1, int tau2, int tau3, int tau4, int prgType) {
		this.name = name;
		this.cat = cat;
		this.q = q;
		this.L = L;
		this.v = v;
		this.m = m;
		this.fc = fc;
		this.fe = fe;
		this.fc0 = fc0;
		this.tau1 = tau1;
		this.tau2 = tau2;
		this.tau3 = tau3;
		this.tau4 = tau4;
		this.prgType = prgType;
		if (q == 7) {
			this.ceilLog2Q = 3;
		}
		else if (q == 31) {
			this.ceilLog2Q = 5;
		}
		else if (q == 127) {
			this.ceilLog2Q = 7;
		}
		else {
			throw new System.ArgumentException("unsupported q=" + q);
		}
		if (cat == 1) {
			this.seedLen = 16;
		}
		else if (cat == 3) {
			this.seedLen = 24;
		}
		else if (cat == 5) {
			this.seedLen = 32;
		}
		else {
			throw new System.ArgumentException("unsupported security cat=" + cat);
		}
		this.saltLen = this.seedLen;
		this.V = v / L;
		this.M = m / L;
		this.N = (v + m) / L;
		int p3Bits = m * (M * (M + 1) / 2) * L * ceilLog2Q;
		int p3Bytes = (p3Bits + 7) >>> 3;
		this.pkBytes = seedLen + p3Bytes;
		this.skBytes = 2 * seedLen;
		int sigBits = (saltLen << 3) + N * L * ceilLog2Q;
		this.sigBytes = (sigBits + 7) >>> 3;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int Category {
		get {
			return cat;
		}
	}

	public virtual int Q {
		get {
			return q;
		}
	}

	public virtual int GetL() {
		return L;
	}

	public virtual int GetV() {
		return v;
	}

	public virtual int GetM() {
		return m;
	}

	public virtual int Fc {
		get {
			return fc;
		}
	}

	public virtual int Fe {
		get {
			return fe;
		}
	}

	public virtual int Fc0 {
		get {
			return fc0;
		}
	}

	public virtual int Tau1 {
		get {
			return tau1;
		}
	}

	public virtual int Tau2 {
		get {
			return tau2;
		}
	}

	public virtual int Tau3 {
		get {
			return tau3;
		}
	}

	public virtual int Tau4 {
		get {
			return tau4;
		}
	}

	public virtual int PrgType {
		get {
			return prgType;
		}
	}

	public virtual int CeilLog2Q {
		get {
			return ceilLog2Q;
		}
	}

	public virtual int SeedLen {
		get {
			return seedLen;
		}
	}

	public virtual int SaltLen {
		get {
			return saltLen;
		}
	}

	public virtual int MuLen {
		get {
			return muLen;
		}
	}

	public virtual int BigV {
		get {
			return V;
		}
	}

	public virtual int BigM {
		get {
			return M;
		}
	}

	public virtual int BigN {
		get {
			return N;
		}
	}

	public virtual int PublicKeyBytes {
		get {
			return pkBytes;
		}
	}

	public virtual int PrivateKeyBytes {
		get {
			return skBytes;
		}
	}

	public virtual int SignatureBytes {
		get {
			return sigBytes;
		}
	}

	internal virtual int Perm(int i) {
		return i <= (fe - 1) ? (fe - 1 - i) : (L + fe - 1 - i);
	}
}
