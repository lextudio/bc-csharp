namespace Org.BouncyCastle.Tls;

using Sharpen;

public partial interface TlsHeartbeat {
	byte[] GeneratePayload();

	int IdleMillis { get; }

	int TimeoutMillis { get; }
}
