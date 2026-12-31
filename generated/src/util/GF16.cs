namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>GF(2^4) helpers.</summary>
/// <remarks>
/// Deprecated. moved to <see cref="global::Org.BouncyCastle.Math.Raw.Gf16"/>; this type now
/// delegates there and will be removed in a future release.
/// </remarks>
public partial class Gf16 {
	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.Mul"/>.</remarks>
	public static byte Mul(byte a, byte b) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.Mul(a, b);
	}

	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.Mul"/>.</remarks>
	public static int Mul(int a, int b) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.Mul(a, b);
	}

	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.Inv"/>.</remarks>
	public static byte Inv(byte a) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.Inv(a);
	}

	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.Decode"/>.</remarks>
	public static void Decode(byte[] input, byte[] output, int outputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Decode(input, output, outputLen);
	}

	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.Decode"/>.</remarks>
	public static void Decode(byte[] input, int inOff, byte[] output, int outOff, int outputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Decode(input, inOff, output, outOff, outputLen);
	}

	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.Encode"/>.</remarks>
	public static void Encode(byte[] input, byte[] output, int inputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Encode(input, output, inputLen);
	}

	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.Encode"/>.</remarks>
	public static void Encode(byte[] input, byte[] output, int outOff, int inputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Encode(input, output, outOff, inputLen);
	}

	/// <remarks>Deprecated. use <see cref="global::Org.BouncyCastle.Math.Raw.Gf16.InnerProduct"/>.</remarks>
	public static byte InnerProduct(byte[] a, int aOff, byte[] b, int bOff, int rank) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.InnerProduct(a, aOff, b, bOff, rank);
	}
}
