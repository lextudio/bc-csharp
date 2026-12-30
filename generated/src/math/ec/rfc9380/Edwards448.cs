namespace Org.BouncyCastle.Math.EC.Rfc9380;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Ed448 = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;

/*
 * A low-level implementation of the suites for edwards448 specified in
 * <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (Hashing to Elliptic Curves).
 * <p>
 * Points are output in the 57-byte encoding of <a href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</a>, as
 * used for {@link Ed448} public keys. A domain separation tag longer than 255 bytes is replaced by a hash of it, as
 * the RFC specifies.
 * </p>
 */
public abstract partial class Edwards448 {
	/*
	 * The size in bytes of an encoded point.
	 */
	public static readonly int PointSize = Ed448.PublicKeySize;

	/*
	 * Encode a message to a point in the prime-order subgroup, using the {@code encode_to_curve} suite
	 * {@code edwards448_XOF:SHAKE256_ELL2_NU_}.
	 * <p>
	 * The distribution of the result is not uniform; use {@link #hashToCurve(byte[], byte[], int, int, byte[], int)}
	 * where a random oracle is required.
	 * </p>
	 *
	 * @param dst  the domain separation tag, which cannot be empty.
	 * @param m    the message.
	 * @param mOff the offset into {@code m} at which the message starts.
	 * @param mLen the length of the message.
	 * @param p    the buffer to receive the encoded point ({@link #POINT_SIZE} bytes).
	 * @param pOff the offset into {@code p} at which to start writing.
	 */
	public static void EncodeToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff) {
		if (dst == null) {
			throw new System.ArgumentNullException(null, "'dst' cannot be null");
		}
		Arrays.ValidateSegment(m, mOff, mLen);
		Arrays.ValidateSegment(p, pOff, PointSize);
		byte[] fe = HashToField.ForCurve448(dst, m, mOff, mLen, 1);
		try {
			Ed448.Elligator2.MapToSubgroup(fe, 0, p, pOff);
		}
		finally {
			Arrays.Clear(fe);
		}
	}

	/*
	 * Hash a message to a point in the prime-order subgroup, using the {@code hash_to_curve} suite
	 * {@code edwards448_XOF:SHAKE256_ELL2_RO_}.
	 *
	 * @param dst  the domain separation tag, which cannot be empty.
	 * @param m    the message.
	 * @param mOff the offset into {@code m} at which the message starts.
	 * @param mLen the length of the message.
	 * @param p    the buffer to receive the encoded point ({@link #POINT_SIZE} bytes).
	 * @param pOff the offset into {@code p} at which to start writing.
	 */
	public static void HashToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff) {
		if (dst == null) {
			throw new System.ArgumentNullException(null, "'dst' cannot be null");
		}
		Arrays.ValidateSegment(m, mOff, mLen);
		Arrays.ValidateSegment(p, pOff, PointSize);
		byte[] fes = HashToField.ForCurve448(dst, m, mOff, mLen, 2);
		try {
			Ed448.Elligator2.MapSumToSubgroup(fes, 0, p, pOff);
		}
		finally {
			Arrays.Clear(fes);
		}
	}
}
