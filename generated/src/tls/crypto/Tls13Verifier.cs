namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Base interface for a TLS 1.3 signature verifier.
 */
public partial interface Tls13Verifier {
	OutputStream GetOutputStream() {
		return OutputStream.From(Stream);
	}

	bool VerifySignature(byte[] signature);
}
