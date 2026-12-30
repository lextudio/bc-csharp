namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;

internal partial class Utils {
	/*
	 * Depending on usage, in some places algorithms are referred to slightly
	 * differently. We try to sort that out here.
	 *
	 * @param exceptions set of exceptions from constraint checking.
	 */
	internal static void AddAliases(Set<string> exceptions) {
		if (exceptions.Contains("RC4")) {
			exceptions.Add("ARC4");
		}
		else if (exceptions.Contains("ARC4")) {
			exceptions.Add("RC4");
		}
	}
}
