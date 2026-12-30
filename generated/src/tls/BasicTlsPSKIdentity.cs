namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * A basic PSK Identity holder.
 */
public partial class BasicTlsPskIdentity : TlsPskIdentity {
	protected byte[] m_identity;

	protected byte[] m_psk;

	public BasicTlsPskIdentity(byte[] identity, byte[] psk) {
		this.m_identity = Arrays.Clone(identity);
		this.m_psk = Arrays.Clone(psk);
	}

	public BasicTlsPskIdentity(string identity, byte[] psk) {
		this.m_identity = Strings.ToUtf8ByteArray(identity);
		this.m_psk = Arrays.Clone(psk);
	}

	public virtual void SkipIdentityHint() {
	}

	public virtual void NotifyIdentityHint(byte[] psk_identity_hint) {
	}

	public virtual byte[] GetPskIdentity() {
		return m_identity;
	}

	public virtual byte[] GetPsk() {
		return Arrays.Clone(m_psk);
	}
}
