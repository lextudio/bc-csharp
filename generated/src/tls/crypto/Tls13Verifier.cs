namespace Org.BouncyCastle.Tls.Crypto;

using Sharpen;

/*
 * Base interface for a TLS 1.3 signature verifier.
 */
public partial interface Tls13Verifier {
	OutputStream GetOutputStream() {
		throw new System.NotSupportedException();
	}

	bool VerifySignature(byte[] signature);
}
