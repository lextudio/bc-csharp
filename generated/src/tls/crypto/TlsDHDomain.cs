namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Domain interface to service factory for creating Diffie-Hellman operators.</summary>
public partial interface ITlsDHDomain {
	/// <summary>Return an agreement operator suitable for ephemeral Diffie-Hellman.</summary>
	/// <returns>a key agreement operator.</returns>
	ITlsAgreement CreateDH();
}

public sealed class TlsDHDomainLambda(System.Func<ITlsAgreement> body) : ITlsDHDomain {
	public ITlsAgreement CreateDH() {
		return body();
	}
}
