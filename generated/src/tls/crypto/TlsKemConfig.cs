namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

public partial class TlsKemConfig {
	protected readonly int m_namedGroup;

	protected readonly bool m_isServer;

	public TlsKemConfig(int namedGroup, bool isServer) {
		this.m_namedGroup = namedGroup;
		this.m_isServer = isServer;
	}

	public virtual int NamedGroup {
		get {
			return m_namedGroup;
		}
	}

	public virtual bool IsServer {
		get {
			return m_isServer;
		}
	}
}
