namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface ITlsKemDomain {
	ITlsAgreement CreateKem();
}

public sealed class TlsKemDomainLambda(System.Func<ITlsAgreement> body) : ITlsKemDomain {
	public ITlsAgreement CreateKem() {
		return body();
	}
}
