namespace Org.BouncyCastle.Tls.Crypto;

using Sharpen;

public partial interface TlsStreamVerifier {
	OutputStream GetOutputStream() {
		return OutputStream.From(Stream);
	}

	bool IsVerified();
}
