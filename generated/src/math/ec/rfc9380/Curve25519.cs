namespace Org.BouncyCastle.Math.EC.Rfc9380;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;

/// <summary>
/// A low-level implementation of the suites for curve25519 specified in
/// <see href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</see> (Hashing to Elliptic Curves).
/// </summary>
/// <remarks>
/// The methods here give the result in the form used by <see cref="X25519"/>, i.e. the 32-byte encoding of the u-coordinate
/// only. The v-coordinate of the point is not output, and the neutral element (which no known message hashes to) is
/// output as zero. A domain separation tag longer than 255 bytes is replaced by a hash of it, as the RFC specifies.
/// </remarks>
public abstract partial class Curve25519 {
	/// <summary>
	/// Encode a message to a point in the prime-order subgroup, using the <c>encode_to_curve</c> suite
	/// <c>curve25519_XMD:SHA-512_ELL2_NU_</c>, and output its u-coordinate.
	/// </summary>
	/// <param name="dst">the domain separation tag, which cannot be empty.</param>
	/// <param name="m">the message.</param>
	/// <param name="mOff">the offset into <c>m</c> at which the message starts.</param>
	/// <param name="mLen">the length of the message.</param>
	/// <param name="u">the buffer to receive the u-coordinate (<see cref="X25519.PointSize"/> bytes).</param>
	/// <param name="uOff">the offset into <c>u</c> at which to start writing.</param>
	/// <remarks>
	/// The distribution of the result is not uniform; use
	/// <see cref="Curve25519.HashToCurveX25519"/> where a random oracle is required.
	/// </remarks>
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

	/// <summary>
	/// Hash a message to a point in the prime-order subgroup, using the <c>hash_to_curve</c> suite
	/// <c>curve25519_XMD:SHA-512_ELL2_RO_</c>, and output its u-coordinate.
	/// </summary>
	/// <param name="dst">the domain separation tag, which cannot be empty.</param>
	/// <param name="m">the message.</param>
	/// <param name="mOff">the offset into <c>m</c> at which the message starts.</param>
	/// <param name="mLen">the length of the message.</param>
	/// <param name="u">the buffer to receive the u-coordinate (<see cref="X25519.PointSize"/> bytes).</param>
	/// <param name="uOff">the offset into <c>u</c> at which to start writing.</param>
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
