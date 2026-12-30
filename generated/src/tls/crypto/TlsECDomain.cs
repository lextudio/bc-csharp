namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Domain interface to service factory for creating Elliptic-Curve (EC) based operators.
 */
public partial interface TlsECDomain {
	/*
	 * Return an agreement operator suitable for ephemeral EC Diffie-Hellman.
	 *
	 * @return a key agreement operator.
	 */
	TlsAgreement CreateECDH();
}

public sealed class TlsECDomainLambda(System.Func<TlsAgreement> body) : TlsECDomain {
	public TlsAgreement CreateECDH() {
		return body();
	}
}
