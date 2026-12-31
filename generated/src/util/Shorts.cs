namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

/// <summary>Utility methods and constants for shorts.</summary>
public partial class Shorts {
	public const int Bytes = 2;

	public const int Size = 16;

	public static short? ValueOf(short value) {
		return Short.ValueOf(value);
	}

	public static void XorTo(int len, short[] x, short[] z) {
		for (int i = 0; i < len; ++i) {
			z[i] ^= x[i];
		}
	}
}
