namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/// <summary>Base interface for a TLS 1.3 signature verifier.</summary>
public partial interface ITls13Verifier {
	OutputStream OutputStream {
		get {
			return OutputStream.From(Stream);
		}
	}

	bool VerifySignature(byte[] signature);
}
