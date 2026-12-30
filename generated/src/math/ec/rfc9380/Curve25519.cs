namespace Org.BouncyCastle.Math.EC.Rfc9380;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;

/*
 * A low-level implementation of the suites for curve25519 specified in
 * <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a> (Hashing to Elliptic Curves).
 * <p>
 * The methods here give the result in the form used by {@link X25519}, i.e. the 32-byte encoding of the u-coordinate
 * only. The v-coordinate of the point is not output, and the neutral element (which no known message hashes to) is
 * output as zero. A domain separation tag longer than 255 bytes is replaced by a hash of it, as the RFC specifies.
 * </p>
 */
public abstract partial class Curve25519 {
	/*
	 * Encode a message to a point in the prime-order subgroup, using the {@code encode_to_curve} suite
	 * {@code curve25519_XMD:SHA-512_ELL2_NU_}, and output its u-coordinate.
	 * <p>
	 * The distribution of the result is not uniform; use
	 * {@link #hashToCurveX25519(byte[], byte[], int, int, byte[], int)} where a random oracle is required.
	 * </p>
	 *
	 * @param dst  the domain separation tag, which cannot be empty.
	 * @param m    the message.
	 * @param mOff the offset into {@code m} at which the message starts.
	 * @param mLen the length of the message.
	 * @param u    the buffer to receive the u-coordinate ({@link X25519#POINT_SIZE} bytes).
	 * @param uOff the offset into {@code u} at which to start writing.
	 */
	public static void EncodeToCurveX25519(byte[] dst, byte[] m, int mOff, int mLen, byte[] u, int uOff) {
		if (dst == null) {
			throw new System.ArgumentNullException(null, "'dst' cannot be null");
		}
		Arrays.ValidateSegment(m, mOff, mLen);
		Arrays.ValidateSegment(u, uOff, X25519.PointSize);
		byte[] fe = HashToField.ForCurve25519(dst, m, mOff, mLen, 1);
		try {
			X25519.Elligator2.MapToSubgroup(fe, 0, u, uOff);
		}
		finally {
			Arrays.Clear(fe);
		}
	}

	/*
	 * Hash a message to a point in the prime-order subgroup, using the {@code hash_to_curve} suite
	 * {@code curve25519_XMD:SHA-512_ELL2_RO_}, and output its u-coordinate.
	 *
	 * @param dst  the domain separation tag, which cannot be empty.
	 * @param m    the message.
	 * @param mOff the offset into {@code m} at which the message starts.
	 * @param mLen the length of the message.
	 * @param u    the buffer to receive the u-coordinate ({@link X25519#POINT_SIZE} bytes).
	 * @param uOff the offset into {@code u} at which to start writing.
	 */
	public static void HashToCurveX25519(byte[] dst, byte[] m, int mOff, int mLen, byte[] u, int uOff) {
		if (dst == null) {
			throw new System.ArgumentNullException(null, "'dst' cannot be null");
		}
		Arrays.ValidateSegment(m, mOff, mLen);
		Arrays.ValidateSegment(u, uOff, X25519.PointSize);
		byte[] fes = HashToField.ForCurve25519(dst, m, mOff, mLen, 2);
		try {
			X25519.Elligator2.MapSumToSubgroup(fes, 0, u, uOff);
		}
		finally {
			Arrays.Clear(fes);
		}
	}
}
