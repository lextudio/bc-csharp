namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial interface ITlsStreamSigner {
	OutputStream OutputStream {
		get {
			return OutputStream.From(Stream);
		}
	}

	byte[] Signature { get; }
}
