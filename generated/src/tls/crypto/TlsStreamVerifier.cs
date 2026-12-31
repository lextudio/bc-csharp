namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface ITlsStreamVerifier {
	OutputStream OutputStream {
		get {
			return OutputStream.From(Stream);
		}
	}

	bool IsVerified { get; }
}
