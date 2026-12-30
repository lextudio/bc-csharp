namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface TlsStreamSigner {
	OutputStream GetOutputStream() {
		return OutputStream.From(Stream);
	}

	byte[] GetSignature();
}
