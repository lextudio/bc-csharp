namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

public partial interface TlsPsk {
	byte[] Identity { get; }

	TlsSecret Key { get; }

	int PrfAlgorithm { get; }
}
