namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Precomputed constants of the SQIsign v3.0 parameter set p324_3, p = 3 * 2^324 - 1 (NIST security level I).
/// </summary>
/// <remarks>
/// <para>
/// Generated from the parameter-set headers and the tables in <c>src/precomp/ref/p324_3/</c> of the reference
/// implementation (the-sqisign, tag <c>nist-v3</c>, commit <c>6d017708db</c>); do not edit by hand. The C tables
/// hold field elements in Montgomery form for several limb layouts; every layout decodes to the same values,
/// which are given here as canonical integers in [0, p), in hexadecimal.
/// </para>
/// <para>
/// Constants the generic code derives instead are not repeated: 2^lambda, 2^(lambda + 2) and 2^f, the curve E0
/// itself (A = 0, C = 1), the maximal order O0 and <c>QUATALG_PINFTY</c> (which is p); the C tables agreed with
/// each of them when this file was generated. <c>SEC_DEGREE</c> is the next prime after p * 2^(2 lambda) and
/// <c>QUAT_PRIME_COFACTOR</c> the next prime after a power of two, as the package tests check.
/// </para>
/// </remarks>
internal sealed partial class PrecompP324 {
	private PrecompP324() {
	}

	internal const string NAME = "p324_3";

	/// <summary>The prime p (sqisign_parameters.txt).</summary>
	internal const string P = "2fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

	// encoded_sizes.h
	internal const int SECURITY_BITS = 128;

	internal const int RESPONSE_BITS = 196;

	internal const int RESPONSE_BYTES = 25;

	internal const int FP_ENCODED_BYTES = 41;

	internal const int CHALLENGE_BYTES = 16;

	internal const int PUBLICKEY_BYTES = 83;

	internal const int SECRETKEY_BYTES = 270;

	internal const int SIGNATURE_BYTES = 200;

	/// <summary>Limbs of an <c>ibz_t</c> with 64-bit limbs; <c>64 * IBZ_NLIMBS</c> bits bound every integer.</summary>
	internal const int IBZ_NLIMBS = 30;

	// ec_params.h, ec_params.c, fp_constants.h
	internal const int TORSION_EVEN_POWER = 324;

	/// <summary>(p + 1) / 2^f, <c>p_cofactor_for_2f</c>.</summary>
	internal const int P_COFACTOR_FOR_2F = 3;

	/// <summary>Words of a scalar modulo the group order with 64-bit words.</summary>
	internal const int NWORDS_ORDER = 6;

	// quaternion_constants.h
	internal const int QUAT_PRIMALITY_NUM_ITER = 64;

	internal const int QUAT_EQUIV_BOUND_COEFF = 15;

	internal const int QUAT_QLAPOTY_USED_POWER_OF_TWO = 322;

	internal const int QUAT_P_BITS = 326;

	internal const int QUAT_SQRT_P_BITS = 163;

	/// <summary>floor(sqrt(p)), <c>QUAT_SQRT_P_HEX</c>.</summary>
	internal const string QUAT_SQRT_P = "6ed9eba16132a9cec95d0b5c1e2e0ee249760d331";

	// torsion_constants.c, quaternion_data.c
	/// <summary><c>SEC_DEGREE</c>, also <c>COM_DEGREE</c>: the next prime after p * 2^256.</summary>
	internal const string SEC_DEGREE = "2fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000009b";

	/// <summary><c>QUAT_prime_cofactor</c>: the next prime after 2^146, 2^146 + 85.</summary>
	internal const string QUAT_PRIME_COFACTOR = "4000000000000000000000000000000000055";

	// e0_basis.c, endomorphism_action.c: affine x-coordinates (re, im) of the basis of E0[2^f]
	internal static readonly string[] BASIS_E0_PX = new string[] { "2f5794ac8c12fd0aa9eecce1ef59c845e644efb1d83bfe12d9d1144badb77c74f532d79d7af17bc4d3", "1f5213ad2a961e68b62dd1e7a52f8a3773a68fca0fd2de384700119ccad18f95397269898753ba602e" };

	internal static readonly string[] BASIS_E0_QX = new string[] { "17ff26f770aaa7aa48966aedb5ef8c28b0849e0672ca488a3484a008019f4bf11279512257b1a6385b", "1da20dc6de567fd2bf17e29fa4a4c8a42bef024ed5030c5fac90d216a62228926fcbee6d95945b36bb" };

	internal static readonly string[] BASIS_E0_PMQX = new string[] { "275c77d2683d4be786ffc592d13cc1598380dff1ea4c43a970566b6c0cc71baa89ed7b974c9fcbe0e6", "8bb9f6ef00d5a29d48266c7948f50f1d4ad6a02848ff466134678bc02ad9aedbb6514fbc5bef7a427" };

	// endomorphism_action.c: the actions of i, j, k and of the O0 generators gen2, gen3, gen4 on that basis,
	// each 2x2 matrix as m[0][0], m[0][1], m[1][0], m[1][1], entries in [0, 2^f)
	internal static readonly string[] ACTION_I = new string[] { "aa13b93638dd194fd68b1539d6abf5d9b354d65dc452cb133526024d24f509054322beb5e60469e6d", "72880b5ef20ea83fdea5ca9028ef5f98c46323737ad5faaee70a53f7c91113c33ec69680df262c1ba", "6f28bcabec2b4a7959ccb5ba67dfe600d895b73a5d9601a7872106a16d914e980822b261335eac3c7", "55ec46c9c722e6b02974eac629540a264cab29a23bad34eccad9fdb2db0af6fabcdd414a19fb96193" };

	internal static readonly string[] ACTION_J = new string[] { "2a13b93638dd194fd68b1539d6abf5d9b354d65dc452cb133526024d24f509054322beb5e60469e6d", "63d020c6e13403648bee4dc2f68bf0fc512455097910ac33325a768893a1516f3f18550703c8adda8", "ef28bcabec2b4a7959ccb5ba67dfe600d895b73a5d9601a7872106a16d914e980822b261335eac3c7", "d5ec46c9c722e6b02974eac629540a264cab29a23bad34eccad9fdb2db0af6fabcdd414a19fb96193" };

	internal static readonly string[] ACTION_K = new string[] { "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "2add57fbcfc3325dd08f3cce1d3cc98d0c50cd0df306419e5ba1f5269f4e166230655a8733764c856", "0", "800000000000000000000000000000000000000000000000000000000000000000000000000000001" };

	internal static readonly string[] ACTION_GEN2 = new string[] { "aa13b93638dd194fd68b1539d6abf5d9b354d65dc452cb133526024d24f509054322beb5e60469e6d", "72880b5ef20ea83fdea5ca9028ef5f98c46323737ad5faaee70a53f7c91113c33ec69680df262c1ba", "6f28bcabec2b4a7959ccb5ba67dfe600d895b73a5d9601a7872106a16d914e980822b261335eac3c7", "55ec46c9c722e6b02974eac629540a264cab29a23bad34eccad9fdb2db0af6fabcdd414a19fb96193" };

	internal static readonly string[] ACTION_GEN3 = new string[] { "6a13b93638dd194fd68b1539d6abf5d9b354d65dc452cb133526024d24f509054322beb5e60469e6d", "6b2c1612e9a155d2354a0c298fbda84a8ac3bc3e79f353710cb265402e5932993eef75c3f1776cfb1", "2f28bcabec2b4a7959ccb5ba67dfe600d895b73a5d9601a7872106a16d914e980822b261335eac3c7", "95ec46c9c722e6b02974eac629540a264cab29a23bad34eccad9fdb2db0af6fabcdd414a19fb96193" };

	internal static readonly string[] ACTION_GEN4 = new string[] { "400000000000000000000000000000000000000000000000000000000000000000000000000000000", "956eabfde7e1992ee8479e670e9e64c686286686f98320cf2dd0fa934fa70b311832ad4399bb2642b", "800000000000000000000000000000000000000000000000000000000000000000000000000000000", "c00000000000000000000000000000000000000000000000000000000000000000000000000000001" };
}
