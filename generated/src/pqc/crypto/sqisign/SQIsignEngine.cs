namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;

/// <summary>
/// The constants of one SQIsign v3.0 parameter set and its field: what the reference implementation's generic
/// (<c>lvlx</c>) code reads from the per-set headers and precomputed tables. One instance per parameter set, built
/// on first use from <see cref="PrecompP324"/>, <see cref="PrecompP500"/> or <see cref="PrecompP664"/>; instances are immutable and
/// shared.
/// </summary>
/// <remarks>
/// The parameter sets are named by their prime, as upstream names them: p324_3 = 3 * 2^324 - 1 (NIST level I),
/// p500_27 = 27 * 2^500 - 1 (level III) and p664_17 = 17 * 2^664 - 1 (level V).
/// </remarks>
internal sealed partial class SQIsignEngine {
	/// <summary>
	/// <c>EC_EXTRA_TORSION</c>: the public-key and challenge torsion bases have order 2^(lambda + 2).
	/// </summary>
	internal const int EC_EXTRA_TORSION = 2;

	/// <summary>
	/// <c>HD_EXTRA_TORSION</c>: a 2-dimensional chain of length n takes kernel points of order 2^(n + 2).
	/// </summary>
	internal const int HD_EXTRA_TORSION = 2;

	internal readonly string name;

	internal readonly Fp2Field gf;

	internal readonly BigInteger p;

	/// <summary><c>SECURITY_BITS</c> = <c>CHALLENGE_BITS</c> = <c>CHALLENGE_POWER</c>.</summary>
	internal readonly int lambda;

	/// <summary><c>TORSION_EVEN_POWER</c>: p + 1 = cofactor * 2^f.</summary>
	internal readonly int f;

	/// <summary><c>p_cofactor_for_2f</c>: (p + 1) / 2^f.</summary>
	internal readonly int pCofactorFor2f;

	// encoded_sizes.h
	internal readonly int fpEncodedBytes;

	internal readonly int fp2EncodedBytes;

	internal readonly int challengeBytes;

	internal readonly int responseBits;

	internal readonly int responseBytes;

	internal readonly int publicKeyBytes;

	internal readonly int secretKeyBytes;

	internal readonly int signatureBytes;

	/// <summary><c>IBZ_MAX_BITS</c> = 64 * <c>IBZ_NLIMBS</c>: the width every C integer is bounded by.</summary>
	internal readonly int ibzMaxBits;

	/// <summary><c>NWORDS_ORDER * NUM_BITS_LIMB</c> with 64-bit words.</summary>
	internal readonly int orderBits;

	// quaternion_constants.h
	internal readonly int primalityNumIter;

	internal readonly int equivBoundCoeff;

	internal readonly int qlapotyUsedPowerOfTwo;

	internal readonly int quatPBits;

	internal readonly int quatSqrtPBits;

	/// <summary>floor(sqrt(p)).</summary>
	internal readonly BigInteger quatSqrtP;

	// torsion_constants.c, quaternion_data.c
	internal readonly BigInteger twoToChallengeBits;

	internal readonly BigInteger secDegree;

	internal readonly BigInteger comDegree;

	internal readonly BigInteger quatPrimeCofactor;

	// e0_basis.c, endomorphism_action.c
	/// <summary>
	/// Affine x-coordinates of <c>BASIS_EVEN</c> = (P, Q, P - Q) on E0 : y^2 = x^3 + x, as (re, im).
	/// </summary>
	private readonly BigInteger[] basisE0Px;

	private readonly BigInteger[] basisE0Qx;

	private readonly BigInteger[] basisE0PmQx;

	/// <summary>
	/// <c>ACTION_I</c>, ..., <c>ACTION_GEN4</c>, each 2x2 matrix row-major with entries in [0, 2^f).
	/// </summary>
	private readonly BigInteger[][] actions;

	internal const int ACTION_I = 0;

	internal const int ACTION_J = 1;

	internal const int ACTION_K = 2;

	internal const int ACTION_GEN2 = 3;

	internal const int ACTION_GEN3 = 4;

	internal const int ACTION_GEN4 = 5;

	/// <summary>The bounds of the lattice reductions, <c>lll_config.h</c>.</summary>
	internal readonly LllConfig lll;

	// the elliptic-curve layer over this set's field, src/ec
	internal readonly EcArith ec;

	internal readonly EcIsogeny ecIsog;

	internal readonly EcTorsionBasis ecBasis;

	internal readonly EcPairing ecPairing;

	// chains of (2, 2)-isogenies between products of curves, src/hd
	internal readonly HdTheta hdTheta;

	internal readonly HdGluing hdGluing;

	internal readonly HdSplitting hdSplitting;

	internal readonly HdChain hd;

	// the encodings and verification, src/verification
	internal readonly SQIsignEncode encode;

	internal readonly SQIsignVerify verify;

	// integers and quaternions, src/mp and src/quaternion; the Ibz constants are read only
	internal readonly Mp mp;

	/// <summary><c>QUATALG_PINFTY.p</c>.</summary>
	internal readonly Ibz quatP;

	/// <summary><c>SEC_DEGREE</c>, <c>COM_DEGREE</c>, <c>QUAT_prime_cofactor</c>.</summary>
	internal readonly Ibz secDegreeIbz;

	internal readonly Ibz comDegreeIbz;

	internal readonly Ibz quatPrimeCofactorIbz;

	internal readonly LllDim2 lllDim2;

	internal readonly LllDim4 lllDim4;

	internal readonly QuatArith quatArith;

	internal readonly QuatLattices quatLattices;

	internal readonly QuatIdeals quatIdeals;

	internal readonly QuatQlapoty qlapoty;

	// between ideals and isogenies, src/id2iso; key generation and signing, src/signature
	internal readonly Id2Iso id2iso;

	internal readonly SQIsignKeyGen keyGen;

	internal readonly SQIsignSign sign;

	internal SQIsignEngine(string name, string p, int securityBits, int responseBits, int responseBytes, int fpEncodedBytes, int challengeBytes, int publicKeyBytes, int secretKeyBytes, int signatureBytes, int ibzNLimbs, int torsionEvenPower, int pCofactorFor2f, int nwordsOrder, int primalityNumIter, int equivBoundCoeff, int qlapotyUsedPowerOfTwo, int quatPBits, int quatSqrtPBits, string quatSqrtP, string secDegree, string quatPrimeCofactor, string[] basisE0Px, string[] basisE0Qx, string[] basisE0PmQx, string[][] actions) {
		this.name = name;
		this.p = new BigInteger(p, 16);
		this.gf = new Fp2Field(this.p);
		this.lambda = securityBits;
		this.f = torsionEvenPower;
		this.pCofactorFor2f = pCofactorFor2f;
		this.fpEncodedBytes = fpEncodedBytes;
		this.fp2EncodedBytes = 2 * fpEncodedBytes;
		this.challengeBytes = challengeBytes;
		this.responseBits = responseBits;
		this.responseBytes = responseBytes;
		this.publicKeyBytes = publicKeyBytes;
		this.secretKeyBytes = secretKeyBytes;
		this.signatureBytes = signatureBytes;
		this.ibzMaxBits = 64 * ibzNLimbs;
		this.orderBits = 64 * nwordsOrder;
		this.primalityNumIter = primalityNumIter;
		this.equivBoundCoeff = equivBoundCoeff;
		this.qlapotyUsedPowerOfTwo = qlapotyUsedPowerOfTwo;
		this.quatPBits = quatPBits;
		this.quatSqrtPBits = quatSqrtPBits;
		this.quatSqrtP = new BigInteger(quatSqrtP, 16);
		this.twoToChallengeBits = BigIntegers.One.ShiftLeft(securityBits);
		this.secDegree = new BigInteger(secDegree, 16);
		this.comDegree = this.secDegree;
		this.quatPrimeCofactor = new BigInteger(quatPrimeCofactor, 16);
		this.basisE0Px = Hex(basisE0Px);
		this.basisE0Qx = Hex(basisE0Qx);
		this.basisE0PmQx = Hex(basisE0PmQx);
		this.actions = new BigInteger[actions.Length][];
		for (int i = 0; i < actions.Length; i++) {
			this.actions[i] = Hex(actions[i]);
		}
		this.lll = new LllConfig(securityBits, quatPBits, quatSqrtPBits, ibzMaxBits);
		// last: these read the fields above
		this.ec = new EcArith(gf, orderBits);
		this.ecIsog = new EcIsogeny(gf, ec);
		this.ecBasis = new EcTorsionBasis(this, ec);
		this.ecPairing = new EcPairing(this, ec);
		this.hdTheta = new HdTheta(gf, ec);
		this.hdGluing = new HdGluing(gf, ec, hdTheta);
		this.hdSplitting = new HdSplitting(gf, ecIsog, hdTheta);
		this.hd = new HdChain(gf, ec, hdTheta, hdGluing, hdSplitting);
		this.encode = new SQIsignEncode(this);
		this.verify = new SQIsignVerify(this);
		this.mp = new Mp(ibzMaxBits);
		this.quatP = Ibz.Constant(this.p);
		this.secDegreeIbz = Ibz.Constant(this.secDegree);
		this.comDegreeIbz = Ibz.Constant(this.comDegree);
		this.quatPrimeCofactorIbz = Ibz.Constant(this.quatPrimeCofactor);
		this.lllDim2 = new LllDim2(mp.maxBits, lll, quatP, Ibz.Constant(this.quatSqrtP));
		this.lllDim4 = new LllDim4(mp.maxBits, lll);
		this.quatArith = new QuatArith(mp, quatP, lllDim2);
		this.quatLattices = new QuatLattices(mp, quatArith, lllDim2, lllDim4, quatP, primalityNumIter);
		this.quatIdeals = new QuatIdeals(mp, quatArith, quatLattices, quatP, quatPrimeCofactorIbz, equivBoundCoeff, primalityNumIter);
		this.qlapoty = new QuatQlapoty(mp, quatArith, quatIdeals, lllDim2, quatP, qlapotyUsedPowerOfTwo, primalityNumIter);
		this.id2iso = new Id2Iso(this);
		this.keyGen = new SQIsignKeyGen(this);
		this.sign = new SQIsignSign(this);
	}

	private static BigInteger[] Hex(string[] values) {
		BigInteger[] @out = new BigInteger[values.Length];
		for (int i = 0; i < values.Length; i++) {
			@out[i] = new BigInteger(values[i], 16);
		}
		return @out;
	}

	/// <summary>A fresh cell holding the x-coordinate of P of <c>BASIS_EVEN</c>.</summary>
	internal Fp2 BasisE0Px() {
		return new Fp2(gf.FpFromBigInteger(basisE0Px[0]), gf.FpFromBigInteger(basisE0Px[1]));
	}

	/// <summary>A fresh cell holding the x-coordinate of Q of <c>BASIS_EVEN</c>.</summary>
	internal Fp2 BasisE0Qx() {
		return new Fp2(gf.FpFromBigInteger(basisE0Qx[0]), gf.FpFromBigInteger(basisE0Qx[1]));
	}

	/// <summary>A fresh cell holding the x-coordinate of P - Q of <c>BASIS_EVEN</c>.</summary>
	internal Fp2 BasisE0PmQx() {
		return new Fp2(gf.FpFromBigInteger(basisE0PmQx[0]), gf.FpFromBigInteger(basisE0PmQx[1]));
	}

	/// <summary>
	/// Entry (row, col) of the 2x2 action matrix <c>which</c> (<c>ACTION_I</c> ... <c>ACTION_GEN4</c>).
	/// </summary>
	internal BigInteger Action(int which, int row, int col) {
		return actions[which][2 * row + col];
	}

	internal static SQIsignEngine DoP324() {
		return SQIsignEngine.P324.INSTANCE;
	}

	internal static SQIsignEngine DoP500() {
		return SQIsignEngine.P500.INSTANCE;
	}

	internal static SQIsignEngine DoP664() {
		return SQIsignEngine.P664.INSTANCE;
	}

	// one holder per set, so a set's constants are built the first time that set is used
	internal sealed partial class P324 {
		internal static readonly SQIsignEngine INSTANCE = new SQIsignEngine(PrecompP324.NAME, PrecompP324.P, PrecompP324.SECURITY_BITS, PrecompP324.RESPONSE_BITS, PrecompP324.RESPONSE_BYTES, PrecompP324.FP_ENCODED_BYTES, PrecompP324.CHALLENGE_BYTES, PrecompP324.PUBLICKEY_BYTES, PrecompP324.SECRETKEY_BYTES, PrecompP324.SIGNATURE_BYTES, PrecompP324.IBZ_NLIMBS, PrecompP324.TORSION_EVEN_POWER, PrecompP324.P_COFACTOR_FOR_2F, PrecompP324.NWORDS_ORDER, PrecompP324.QUAT_PRIMALITY_NUM_ITER, PrecompP324.QUAT_EQUIV_BOUND_COEFF, PrecompP324.QUAT_QLAPOTY_USED_POWER_OF_TWO, PrecompP324.QUAT_P_BITS, PrecompP324.QUAT_SQRT_P_BITS, PrecompP324.QUAT_SQRT_P, PrecompP324.SEC_DEGREE, PrecompP324.QUAT_PRIME_COFACTOR, PrecompP324.BASIS_E0_PX, PrecompP324.BASIS_E0_QX, PrecompP324.BASIS_E0_PMQX, new string[][] { PrecompP324.ACTION_I, PrecompP324.ACTION_J, PrecompP324.ACTION_K, PrecompP324.ACTION_GEN2, PrecompP324.ACTION_GEN3, PrecompP324.ACTION_GEN4 });
	}

	internal sealed partial class P500 {
		internal static readonly SQIsignEngine INSTANCE = new SQIsignEngine(PrecompP500.NAME, PrecompP500.P, PrecompP500.SECURITY_BITS, PrecompP500.RESPONSE_BITS, PrecompP500.RESPONSE_BYTES, PrecompP500.FP_ENCODED_BYTES, PrecompP500.CHALLENGE_BYTES, PrecompP500.PUBLICKEY_BYTES, PrecompP500.SECRETKEY_BYTES, PrecompP500.SIGNATURE_BYTES, PrecompP500.IBZ_NLIMBS, PrecompP500.TORSION_EVEN_POWER, PrecompP500.P_COFACTOR_FOR_2F, PrecompP500.NWORDS_ORDER, PrecompP500.QUAT_PRIMALITY_NUM_ITER, PrecompP500.QUAT_EQUIV_BOUND_COEFF, PrecompP500.QUAT_QLAPOTY_USED_POWER_OF_TWO, PrecompP500.QUAT_P_BITS, PrecompP500.QUAT_SQRT_P_BITS, PrecompP500.QUAT_SQRT_P, PrecompP500.SEC_DEGREE, PrecompP500.QUAT_PRIME_COFACTOR, PrecompP500.BASIS_E0_PX, PrecompP500.BASIS_E0_QX, PrecompP500.BASIS_E0_PMQX, new string[][] { PrecompP500.ACTION_I, PrecompP500.ACTION_J, PrecompP500.ACTION_K, PrecompP500.ACTION_GEN2, PrecompP500.ACTION_GEN3, PrecompP500.ACTION_GEN4 });
	}

	internal sealed partial class P664 {
		internal static readonly SQIsignEngine INSTANCE = new SQIsignEngine(PrecompP664.NAME, PrecompP664.P, PrecompP664.SECURITY_BITS, PrecompP664.RESPONSE_BITS, PrecompP664.RESPONSE_BYTES, PrecompP664.FP_ENCODED_BYTES, PrecompP664.CHALLENGE_BYTES, PrecompP664.PUBLICKEY_BYTES, PrecompP664.SECRETKEY_BYTES, PrecompP664.SIGNATURE_BYTES, PrecompP664.IBZ_NLIMBS, PrecompP664.TORSION_EVEN_POWER, PrecompP664.P_COFACTOR_FOR_2F, PrecompP664.NWORDS_ORDER, PrecompP664.QUAT_PRIMALITY_NUM_ITER, PrecompP664.QUAT_EQUIV_BOUND_COEFF, PrecompP664.QUAT_QLAPOTY_USED_POWER_OF_TWO, PrecompP664.QUAT_P_BITS, PrecompP664.QUAT_SQRT_P_BITS, PrecompP664.QUAT_SQRT_P, PrecompP664.SEC_DEGREE, PrecompP664.QUAT_PRIME_COFACTOR, PrecompP664.BASIS_E0_PX, PrecompP664.BASIS_E0_QX, PrecompP664.BASIS_E0_PMQX, new string[][] { PrecompP664.ACTION_I, PrecompP664.ACTION_J, PrecompP664.ACTION_K, PrecompP664.ACTION_GEN2, PrecompP664.ACTION_GEN3, PrecompP664.ACTION_GEN4 });
	}
}
