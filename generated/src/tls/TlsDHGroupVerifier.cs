namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using DHGroup = Org.BouncyCastle.Tls.Crypto.DHGroup;

/*
 * Interface for verifying explicit Diffie-Hellman group parameters.
 */
public partial interface TlsDHGroupVerifier {
	/*
	 * Check whether the given DH group is acceptable for use.
	 *
	 * @param dhGroup the {@link DHGroup} to check
	 * @return true if (and only if) the specified group is acceptable
	 */
	bool Accept(DHGroup dhGroup);
}

public sealed class TlsDHGroupVerifierLambda(System.Func<DHGroup, bool> body) : TlsDHGroupVerifier {
	public bool Accept(DHGroup a0) {
		return body(a0);
	}
}
