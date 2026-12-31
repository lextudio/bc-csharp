namespace Org.BouncyCastle.Math.EC.Rfc9380;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

/// <summary>
/// A low-level implementation of the suites for edwards25519 specified in
/// <see href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</see> (Hashing to Elliptic Curves).
/// </summary>
/// <remarks>
/// Points are output in the 32-byte encoding of <see href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</see>, as
/// used for <see cref="Ed25519"/> public keys. A domain separation tag longer than 255 bytes is replaced by a hash of it, as
/// the RFC specifies.
/// </remarks>
public abstract partial class Edwards25519 {
	/// <summary>The size in bytes of an encoded point.</summary>
	public static readonly int PointSize = Ed25519.PublicKeySize;

	/// <summary>
	/// Encode a message to a point in the prime-order subgroup, using the <c>encode_to_curve</c> suite
	/// <c>edwards25519_XMD:SHA-512_ELL2_NU_</c>.
	/// </summary>
	/// <param name="dst">the domain separation tag, which cannot be empty.</param>
	/// <param name="m">the message.</param>
	/// <param name="mOff">the offset into <c>m</c> at which the message starts.</param>
	/// <param name="mLen">the length of the message.</param>
	/// <param name="p">the buffer to receive the encoded point (<see cref="Edwards25519.PointSize"/> bytes).</param>
	/// <param name="pOff">the offset into <c>p</c> at which to start writing.</param>
	/// <remarks>
	/// The distribution of the result is not uniform; use <see cref="Edwards25519.HashToCurve"/>
	/// where a random oracle is required.
	/// </remarks>
	public static void EncodeToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff) {
		if (dst == null) {
			throw new System.ArgumentNullException(null, "'dst' cannot be null");
		}
		Arrays.ValidateSegment(m, mOff, mLen);
		Arrays.ValidateSegment(p, pOff, PointSize);
		byte[] fe = HashToField.ForCurve25519(dst, m, mOff, mLen, 1);
		try {
			Ed25519.Elligator2.MapToSubgroup(fe, 0, p, pOff);
		}
		finally {
			Arrays.Clear(fe);
		}
	}

	/// <summary>
	/// Hash a message to a point in the prime-order subgroup, using the <c>hash_to_curve</c> suite
	/// <c>edwards25519_XMD:SHA-512_ELL2_RO_</c>.
	/// </summary>
	/// <param name="dst">the domain separation tag, which cannot be empty.</param>
	/// <param name="m">the message.</param>
	/// <param name="mOff">the offset into <c>m</c> at which the message starts.</param>
	/// <param name="mLen">the length of the message.</param>
	/// <param name="p">the buffer to receive the encoded point (<see cref="Edwards25519.PointSize"/> bytes).</param>
	/// <param name="pOff">the offset into <c>p</c> at which to start writing.</param>
	public static void HashToCurve(byte[] dst, byte[] m, int mOff, int mLen, byte[] p, int pOff) {
		if (dst == null) {
			throw new System.ArgumentNullException(null, "'dst' cannot be null");
		}
		Arrays.ValidateSegment(m, mOff, mLen);
		Arrays.ValidateSegment(p, pOff, PointSize);
		byte[] fes = HashToField.ForCurve25519(dst, m, mOff, mLen, 2);
		try {
			Ed25519.Elligator2.MapSumToSubgroup(fes, 0, p, pOff);
		}
		finally {
			Arrays.Clear(fes);
		}
	}
}
