namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;

/*
 * Carrier class for Elliptic Curve parameter configuration.
 */
public partial class TlsECConfig {
	protected readonly int m_namedGroup;

	public TlsECConfig(int namedGroup) {
		this.m_namedGroup = namedGroup;
	}

	/*
	 * Return the group used.
	 *
	 * @return the {@link NamedGroup named group} used.
	 */
	public virtual int NamedGroup {
		get {
			return m_namedGroup;
		}
	}
}
