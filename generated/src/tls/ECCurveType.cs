namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * RFC 4492 5.4
 */
public partial class ECCurveType {
	/*
	 * Indicates the elliptic curve domain parameters are conveyed verbosely, and the
	 * underlying finite field is a prime field.
	 */
	public const short explicit_prime = 1;

	/*
	 * Indicates the elliptic curve domain parameters are conveyed verbosely, and the
	 * underlying finite field is a characteristic-2 field.
	 */
	public const short explicit_char2 = 2;

	/*
	 * Indicates that a named curve is used. This option SHOULD be used when applicable.
	 */
	public const short named_curve = 3;
}
