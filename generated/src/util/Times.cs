namespace Org.BouncyCastle.Utilities;

using Org.BouncyCastle.Sharpen;

public sealed partial class Times {
	public static long NanoTime() {
		return JavaSystem.NanoTime();
	}
}
