namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>
/// Utility methods for interpreting the values of X.509 extensions, so that the provider and the PKIX APIs agree on
/// them. The rules for decoding an extension belong to the extension's own class; the methods here are static and
/// work purely on ASN.1 types.
/// </summary>
/// <remarks>
/// This class is in core only because the provider needs it too; its natural home would otherwise be
/// org.bouncycastle.cert.X509ExtensionUtils in the PKIX APIs.
/// </remarks>
public partial class ExtensionUtilities {
	private ExtensionUtilities() {
	}

	/// <summary>
	/// Return the effective path length constraint of a certificate, following the convention of
	/// java.security.cert.X509Certificate.getBasicConstraints(). A pathLenConstraint is ignored unless cA is true
	/// (RFC 5280 sec. 4.2.1.9), and is capped at Integer.MAX_VALUE, which no certification path could reach.
	/// </summary>
	/// <param name="basicConstraints">the certificate's BasicConstraints extension, or null if it has none.</param>
	/// <returns>
	/// -1 if the certificate is not a CA, otherwise the maximum number of non-self-issued intermediate
	/// certificates that may follow it in a path, which is Integer.MAX_VALUE if there is no pathLenConstraint.
	/// </returns>
	public static int GetPathLenConstraint(BasicConstraints basicConstraints) {
		if (basicConstraints == null || !basicConstraints.IsCA) {
			// if there is a path len constraint and we're not a CA, ignore it! (yes, it happens).
			return -1;
		}
		// never negative, BasicConstraints rejects that
		BigInteger pathLenConstraint = basicConstraints.PathLenConstraint;
		if (pathLenConstraint == null || pathLenConstraint.BitLength() > 31) {
			return Integer.MAX_VALUE;
		}
		return pathLenConstraint.IntValue();
	}
}
