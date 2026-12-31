namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial interface ITlsHeartbeat {
	byte[] GeneratePayload();

	int IdleMillis { get; }

	int TimeoutMillis { get; }
}
