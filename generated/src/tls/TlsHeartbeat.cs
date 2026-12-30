namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface TlsHeartbeat {
	byte[] GeneratePayload();

	int IdleMillis { get; }

	int TimeoutMillis { get; }
}
