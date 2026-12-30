namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/*
 * GF(2^4) helpers.
 *
 * @deprecated moved to {@link org.bouncycastle.math.raw.GF16}; this type now
 * delegates there and will be removed in a future release.
 */
public partial class Gf16 {
	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#mul(byte, byte)}.
	 */
	public static byte Mul(byte a, byte b) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.Mul(a, b);
	}

	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#mul(int, int)}.
	 */
	public static int Mul(int a, int b) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.Mul(a, b);
	}

	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#inv(byte)}.
	 */
	public static byte Inv(byte a) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.Inv(a);
	}

	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#decode(byte[], byte[], int)}.
	 */
	public static void Decode(byte[] input, byte[] output, int outputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Decode(input, output, outputLen);
	}

	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#decode(byte[], int, byte[], int, int)}.
	 */
	public static void Decode(byte[] input, int inOff, byte[] output, int outOff, int outputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Decode(input, inOff, output, outOff, outputLen);
	}

	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#encode(byte[], byte[], int)}.
	 */
	public static void Encode(byte[] input, byte[] output, int inputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Encode(input, output, inputLen);
	}

	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#encode(byte[], byte[], int, int)}.
	 */
	public static void Encode(byte[] input, byte[] output, int outOff, int inputLen) {
		global::Org.BouncyCastle.Math.Raw.Gf16.Encode(input, output, outOff, inputLen);
	}

	/*
	 * @deprecated use {@link org.bouncycastle.math.raw.GF16#innerProduct(byte[], int, byte[], int, int)}.
	 */
	public static byte InnerProduct(byte[] a, int aOff, byte[] b, int bOff, int rank) {
		return global::Org.BouncyCastle.Math.Raw.Gf16.InnerProduct(a, aOff, b, bOff, rank);
	}
}
