namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The per-parameter-set integer and precision bounds of the lattice reductions: port of
/// <c>src/quaternion/ref/lvlx/lll/lll_config.h</c>, with 64-bit limbs (<c>LIMB_ALIGN</c> rounds up to a multiple
/// of 64). The bounds fix the widths and iteration counts of the reductions; the C code's static asserts on them are
/// checked when an instance is built.
/// </summary>
internal sealed partial class LllConfig {
	/// <summary>Bits per limb in <c>LIMB_ALIGN</c>.</summary>
	internal const int LIMB_BITS = 64;

	// lll_config.h constants that do not depend on the parameter set
	internal const int LG_OUTER_MIN = 4;

	internal const int LG_OUTER_HALVE_ROUNDS = 3;

	internal const int FP_NR_ROUNDS = 5;

	internal const int DIM2_THRESHOLD = 30;

	internal const int DIM2_W = 2 * DIM2_THRESHOLD + 3;

	internal const int DIM2I_THRESHOLD = 27;

	internal const int DIM2I_W = 2 * DIM2I_THRESHOLD + 5;

	internal const int DIM2I_UP_SHIFT = 3;

	internal const int DIM2I_INNER_ITS = DIM2I_THRESHOLD + 1;

	// the problem shape
	internal readonly int fpLambda;

	internal readonly int fpPrime;

	internal readonly int fpNorm;

	internal readonly int fpGapPub;

	// the fixed-point scale
	internal readonly int fpUBits;

	internal readonly int fpPBits;

	internal readonly int fpHead;

	internal readonly int fpLBits;

	internal readonly int fpDShift;

	internal readonly int fpEBits;

	// the 2x2 block transforms
	internal readonly int blockUBits;

	internal readonly int lgOuterIts;

	internal readonly int gramTotBits;

	internal readonly int gramWorkBits;

	// LLL
	internal readonly int ctLllTours;

	// the ideal-level entry point
	internal readonly int quatHnfBits;

	internal readonly int quatAinvBits;

	internal readonly int quatAinvOutBits;

	internal readonly int quatBasisBits;

	internal readonly int quatGramBits;

	internal readonly int quatGramShift;

	internal readonly int quatGramOutBits;

	// dimension 2 over Z[i]
	internal readonly int quatSqrtPBits;

	/// <param name="lambda"><c>SECURITY_BITS</c>.</param>
	/// <param name="quatPBits"><c>QUAT_P_BITS</c>, the bit size of p.</param>
	/// <param name="quatSqrtPBits"><c>QUAT_SQRT_P_BITS</c>, the bit size of floor(sqrt(p)).</param>
	/// <param name="ibzMaxBits"><c>IBZ_MAX_BITS</c>, the width bound of every integer.</param>
	internal LllConfig(int lambda, int quatPBits, int quatSqrtPBits, int ibzMaxBits) {
		fpLambda = lambda;
		fpPrime = quatPBits;
		fpNorm = fpPrime + fpLambda;
		fpGapPub = 2 * fpNorm - fpPrime;
		fpUBits = LimbAlign(fpGapPub / 4 + fpLambda / 2);
		fpPBits = LimbAlign(2 * fpUBits + fpLambda);
		fpHead = fpUBits;
		fpLBits = LimbAlign(fpPBits + fpHead);
		fpDShift = fpPrime - fpLambda - fpLambda / 2;
		fpEBits = LimbAlign(2 * fpNorm) - fpDShift;
		blockUBits = LimbAlign(fpGapPub / 4 + fpLambda / 2);
		lgOuterIts = blockUBits / 8;
		gramTotBits = LimbAlign(JavaMath.Max(fpGapPub + fpLambda, 0));
		gramWorkBits = gramTotBits + 32;
		ctLllTours = Log2(fpGapPub) + 4;
		quatHnfBits = fpNorm + 2;
		quatAinvBits = fpUBits + 32;
		quatAinvOutBits = quatAinvBits;
		quatBasisBits = LimbAlign(quatHnfBits + quatAinvOutBits + 2);
		quatGramBits = fpEBits + 40;
		quatGramShift = fpDShift;
		quatGramOutBits = quatGramBits + quatGramShift;
		this.quatSqrtPBits = quatSqrtPBits;
		// lll_config.h's static asserts
		Check((unchecked((long)(61 - 2)) << FP_NR_ROUNDS) + 2 >= fpPBits + 4, "FP_NR_ROUNDS too small");
		Check(gramWorkBits <= ibzMaxBits, "bsum must fit a single ibz_t");
		Check(fpGapPub > 0, "(2N)^2 must exceed p");
		Check(fpLBits >= fpPBits + fpHead, "FP_L_BITS under-sized");
		Check(fpEBits + fpDShift >= 2 * fpNorm, "D must hold (2N)^2");
		Check(gramTotBits >= fpGapPub + fpLambda, "GRAM_TOT_BITS: precision");
		Check(blockUBits > fpGapPub / 4 + 1, "BLOCK_U_BITS below the proven worst-case |U|");
		Check(ibzMaxBits >= fpEBits + blockUBits, "IBZ_MAX_BITS must cover fp_update_block's operands");
		Check(ibzMaxBits >= fpLBits + blockUBits, "IBZ_MAX_BITS must cover fp_update_block's L-domain operands");
		Check(ibzMaxBits >= quatHnfBits + quatAinvOutBits, "IBZ_MAX_BITS must cover hnf->basis * Ainv_out");
		Check(ibzMaxBits >= quatBasisBits, "QUAT_BASIS_BITS must fit one ibz_t");
		Check(ibzMaxBits >= quatGramBits, "QUAT_GRAM_BITS must fit one ibz_t");
		Check(ibzMaxBits >= quatGramOutBits, "QUAT_GRAM_OUT_BITS must fit one ibz_t");
		Check(Dim2iOuterIts(quatSqrtPBits + 1) >= 1, "DIM2I_OUTER_ITS must be positive");
	}

	/// <summary>
	/// <c>lg_outer_its_for_round</c>: outer passes of block-reduction round <c>round</c>, a function of the index
	/// alone.
	/// </summary>
	internal int LgOuterItsForRound(int round) {
		int shift = (round > 1 ? round - 1 : 0) / LG_OUTER_HALVE_ROUNDS;
		int its = lgOuterIts >> (shift > 24 ? 24 : shift);
		return its > LG_OUTER_MIN ? its : LG_OUTER_MIN;
	}

	/// <summary><c>DIM2_OUTER_ITS(in)</c>.</summary>
	internal static int Dim2OuterIts(int @in) {
		return @in / (DIM2_THRESHOLD - 1) + 1;
	}

	/// <summary><c>DIM2_VAL_BITS(in)</c>.</summary>
	internal static int Dim2ValBits(int @in) {
		return @in + 1;
	}

	/// <summary><c>DIM2_WORK_BITS(in)</c>.</summary>
	internal static int Dim2WorkBits(int @in) {
		return Dim2ValBits(@in) + 32;
	}

	/// <summary><c>DIM2_SHIFT_MAX(in)</c>.</summary>
	internal static int Dim2ShiftMax(int @in) {
		return JavaMath.Max(Dim2ValBits(@in) - DIM2_THRESHOLD, 0);
	}

	/// <summary><c>DIM2I_REQ_DROP(in)</c>.</summary>
	internal int Dim2iReqDrop(int @in) {
		return (JavaMath.Max(@in - quatSqrtPBits, 0) + 1) / 2 + 1;
	}

	/// <summary><c>DIM2I_OUTER_ITS(in)</c>.</summary>
	internal int Dim2iOuterIts(int @in) {
		return (Dim2iReqDrop(@in) + DIM2I_THRESHOLD - 2) / (DIM2I_THRESHOLD - 1) + 4;
	}

	/// <summary><c>DIM2I_SHIFT_MAX(in)</c>.</summary>
	internal static int Dim2iShiftMax(int @in) {
		return JavaMath.Max(Dim2ValBits(@in) - DIM2I_THRESHOLD, 0);
	}

	/// <summary><c>DIM2I_HERM_BITS(in)</c>.</summary>
	internal int Dim2iHermBits(int @in) {
		return 2 * Dim2ValBits(@in) + fpPrime + 3;
	}

	/// <summary><c>LIMB_ALIGN(bits)</c>: bits rounded up to a whole 64-bit limb.</summary>
	internal static int LimbAlign(int bits) {
		return ((bits + LIMB_BITS - 1) / LIMB_BITS) * LIMB_BITS;
	}

	/// <summary><c>LOG2(x)</c>: floor(log2(x)) for x &gt; 0.</summary>
	internal static int Log2(int x) {
		int r = -1;
		while (x != 0) {
			x >>>= 1;
			r++;
		}
		return r;
	}

	private static void Check(bool condition, string message) {
		if (!condition) {
			throw new System.InvalidOperationException(message);
		}
	}
}
