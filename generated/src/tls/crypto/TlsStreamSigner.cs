namespace Org.BouncyCastle.Tls.Crypto;

using Sharpen;

public partial interface TlsStreamSigner {
	OutputStream GetOutputStream() {
		throw new System.NotSupportedException();
	}

	byte[] GetSignature();
}
