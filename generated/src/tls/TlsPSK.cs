namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

public partial interface ITlsPsk {
	byte[] Identity { get; }

	ITlsSecret Key { get; }

	int PrfAlgorithm { get; }
}
