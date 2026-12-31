namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using DHGroup = Org.BouncyCastle.Tls.Crypto.DHGroup;

/// <summary>Interface for verifying explicit Diffie-Hellman group parameters.</summary>
public partial interface ITlsDHGroupVerifier {
	/// <summary>Check whether the given DH group is acceptable for use.</summary>
	/// <param name="dhGroup">the <see cref="DHGroup"/> to check</param>
	/// <returns>true if (and only if) the specified group is acceptable</returns>
	bool Accept(DHGroup dhGroup);
}

public sealed class TlsDHGroupVerifierLambda(System.Func<DHGroup, bool> body) : ITlsDHGroupVerifier {
	public bool Accept(DHGroup a0) {
		return body(a0);
	}
}
