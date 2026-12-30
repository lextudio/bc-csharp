namespace Org.BouncyCastle.Crypto.Hash2curve;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Supported profiles for instantiating an instance of HashToEllipticCurve. Each profile supports
 * both hash_to_curve and encode_to_curve operations, according to RFC 9380
 * <p>
 * _NU_ is identical to _RO_, except that the encoding type is encode_to_curve. encode_to_curve is
 * not yet implemented in this lib, thus these options are not yet included
 */
public partial class HashToCurveProfile : Org.BouncyCastle.Sharpen.Enum {
	public static readonly HashToCurveProfile P256_XMD_SHA_256 = (HashToCurveProfile)new HashToCurveProfile(BigInteger.ValueOf(-10), 48, 128, 1, null, null).Init("P256_XMD_SHA_256", 0);

	public static readonly HashToCurveProfile P384_XMD_SHA_384 = (HashToCurveProfile)new HashToCurveProfile(BigInteger.ValueOf(-12), 72, 192, 1, null, null).Init("P384_XMD_SHA_384", 1);

	public static readonly HashToCurveProfile P521_XMD_SHA_512 = (HashToCurveProfile)new HashToCurveProfile(BigInteger.ValueOf(-4), 98, 256, 1, null, null).Init("P521_XMD_SHA_512", 2);

	public static readonly HashToCurveProfile CURVE25519W_XMD_SHA_512_ELL2 = (HashToCurveProfile)new HashToCurveProfile(BigInteger.ValueOf(2), 48, 128, 8, 486662, 1).Init("CURVE25519W_XMD_SHA_512_ELL2", 3);

	/*
	 * BLS12381G1_XMD:SHA-256_SSWU_RO_ from RFC 9380 sec. 8.8.1. The Z and h
	 * fields are not used directly here: Z is fixed inside
	 * {@code BLS12_381G1MapToCurve} (the SSWU map runs on the 11-isogenous
	 * curve E', not on E), and cofactor clearing uses h_eff rather than the
	 * raw cofactor.
	 */
	public static readonly HashToCurveProfile BLS12_381_G1_XMD_SHA_256_SSWU_RO = (HashToCurveProfile)new HashToCurveProfile(BigInteger.ValueOf(11), 64, 128, 1, null, null).Init("BLS12_381_G1_XMD_SHA_256_SSWU_RO", 4);

	private static readonly HashToCurveProfile[] values_ = { P256_XMD_SHA_256, P384_XMD_SHA_384, P521_XMD_SHA_512, CURVE25519W_XMD_SHA_512_ELL2, BLS12_381_G1_XMD_SHA_256_SSWU_RO };

	public static HashToCurveProfile[] Values() {
		return (HashToCurveProfile[])values_.Clone();
	}

	public static HashToCurveProfile ValueOf(string name) {
		return (HashToCurveProfile)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(HashToCurveProfile), name);
	}

	// For future considerations
	// curve448_XOF_SHAKE256_ELL2_RO_(BigInteger.valueOf(-1), 84, 224, 4, 156326, 1),
	// edwards25519_XMD_SHA_512_ELL2_RO_(BigInteger.valueOf(2), 48, 224, 8, 486662, 1),
	// edwards448_XOF_SHAKE256_ELL2_RO_(BigInteger.valueOf(-1), 84, 224, 4, 156326, 1),
	/*
	 * The z value is a value of the curve field that satisfies the following criteria:
	 * <ol>
	 * <li>Z is non-square in F. This is a field object e.g., F = GF(2^521 - 1).</li>
	 * <li>Z is not equal to negative one -1 in the field F.</li>
	 * <li>The polynomial g(x) - Z is irreducible over the field F. In this context, an irreducible
	 * polynomial cannot be factored into polynomials of lower degree, also in the field F</li>
	 * <li>The polynomial g(B / (Z * A)) should be a square number in the field F</li>
	 * </ol>
	 */
	private readonly BigInteger Z;

	/* Block length */
	private readonly int L;

	/* The target security level in bits for the curve */
	private readonly int k;

	/* Effective cofactor */
	private readonly int h;

	/* Montgomery A parameter */
	private readonly int? mJ;

	/* Montgomery B parameter */
	private readonly int? mK;

	internal HashToCurveProfile(BigInteger z, int l, int k, int h, int? mJ, int? mK) {
		this.Z = z;
		this.L = l;
		this.k = k;
		this.h = h;
		this.mJ = mJ;
		this.mK = mK;
	}

	/*
	 * Retrieves the security level in bits associated with this instance.
	 *
	 * @return the value of the field 'k' representing security level in bits
	 */
	public virtual int GetK() {
		return k;
	}

	/*
	 * Retrieves the value of the field 'L' representing the internal block size in bytes associated
	 * with this instance.
	 *
	 * @return the value of the field 'L' representing the internal block size
	 */
	public virtual int GetL() {
		return L;
	}

	/*
	 * Retrieves the value of the field 'Z'.
	 *
	 * @return the value of the field 'Z' as a BigInteger
	 */
	public virtual BigInteger GetZ() {
		return Z;
	}

	/*
	 * Retrieves the value of the field 'h', representing the cofactor associated with this instance.
	 *
	 * @return the value of the field 'h' as an integer
	 */
	public virtual int GetH() {
		return h;
	}

	/*
	 * Retrieves the value of the field 'mJ' representing the associated Montgomery equation parameter A
	 *
	 * @return the value of the field 'mJ' as an Integer
	 */
	public virtual int? GetmJ() {
		return mJ;
	}

	/*
	 * Retrieves the value of the field 'mK' representing the associated Montgomery equation parameter B
	 * specific to the hash-to-curve profile.
	 *
	 * @return the value of the field 'mK' as an Integer
	 */
	public virtual int? GetmK() {
		return mK;
	}
}
