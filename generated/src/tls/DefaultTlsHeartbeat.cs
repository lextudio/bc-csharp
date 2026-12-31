namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class DefaultTlsHeartbeat : ITlsHeartbeat {
	private readonly int idleMillis;

	private readonly int timeoutMillis;

	private int counter = 0;

	public DefaultTlsHeartbeat(int idleMillis, int timeoutMillis) {
		if (idleMillis <= 0) {
			throw new System.ArgumentException("'idleMillis' must be > 0");
		}
		if (timeoutMillis <= 0) {
			throw new System.ArgumentException("'timeoutMillis' must be > 0");
		}
		this.idleMillis = idleMillis;
		this.timeoutMillis = timeoutMillis;
	}

	public virtual byte[] GeneratePayload() {
		lock (this) {
			// NOTE: The counter naturally wraps back to 0
			return Pack.IntToBigEndian(++counter);
		}
	}

	public virtual int IdleMillis {
		get {
			return idleMillis;
		}
	}

	public virtual int TimeoutMillis {
		get {
			return timeoutMillis;
		}
	}
}
