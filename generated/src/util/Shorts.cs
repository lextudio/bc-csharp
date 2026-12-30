namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/*
 * Utility methods and constants for shorts.
 */
public partial class Shorts {
	public const int BYTES = 2;

	public const int SIZE = 16;

	public static short? ValueOf(short value) {
		return Short.ValueOf(value);
	}

	public static void XorTo(int len, short[] x, short[] z) {
		for (int i = 0; i < len; ++i) {
			z[i] ^= x[i];
		}
	}
}
