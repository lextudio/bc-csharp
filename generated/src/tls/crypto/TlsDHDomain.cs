namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Domain interface to service factory for creating Diffie-Hellman operators.
 */
public partial interface TlsDHDomain {
	/*
	 * Return an agreement operator suitable for ephemeral Diffie-Hellman.
	 *
	 * @return a key agreement operator.
	 */
	TlsAgreement CreateDH();
}

public sealed class TlsDHDomainLambda(System.Func<TlsAgreement> body) : TlsDHDomain {
	public TlsAgreement CreateDH() {
		return body();
	}
}
