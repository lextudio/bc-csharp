namespace Org.BouncyCastle.Tls.Crypto;

using Sharpen;

public partial interface TlsStreamVerifier {
	OutputStream GetOutputStream() {
		throw new System.NotSupportedException();
	}

	bool IsVerified();
}
