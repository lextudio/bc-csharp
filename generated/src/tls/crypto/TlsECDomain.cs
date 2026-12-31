namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Domain interface to service factory for creating Elliptic-Curve (EC) based operators.</summary>
public partial interface ITlsECDomain {
	/// <summary>Return an agreement operator suitable for ephemeral EC Diffie-Hellman.</summary>
	/// <returns>a key agreement operator.</returns>
	ITlsAgreement CreateECDH();
}

public sealed class TlsECDomainLambda(System.Func<ITlsAgreement> body) : ITlsECDomain {
	public ITlsAgreement CreateECDH() {
		return body();
	}
}
