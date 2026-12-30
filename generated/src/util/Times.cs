namespace Org.BouncyCastle.Utilities;

using Sharpen;

public sealed partial class Times {
	public static long NanoTime() {
		return JavaSystem.NanoTime();
	}
}
