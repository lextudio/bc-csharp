namespace Org.BouncyCastle.Crypto.Constraints;

using Org.BouncyCastle.Sharpen;

internal partial class Utils {
	/// <summary>
	/// Depending on usage, in some places algorithms are referred to slightly
	/// differently. We try to sort that out here.
	/// </summary>
	/// <param name="exceptions">set of exceptions from constraint checking.</param>
	internal static void AddAliases(Set<string> exceptions) {
		if (exceptions.Contains("RC4")) {
			exceptions.Add("ARC4");
		}
		else if (exceptions.Contains("ARC4")) {
			exceptions.Add("RC4");
		}
	}
}
