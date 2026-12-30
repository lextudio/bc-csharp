namespace Org.BouncyCastle.Tls.Crypto;

using Sharpen;

public partial interface TlsKemDomain {
	TlsAgreement CreateKem();
}

public sealed class TlsKemDomainLambda(System.Func<TlsAgreement> body) : TlsKemDomain {
	public TlsAgreement CreateKem() {
		return body();
	}
}
