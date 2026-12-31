namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>A basic PSK Identity holder.</summary>
public partial class BasicTlsPskIdentity : ITlsPskIdentity {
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

	public virtual byte[] PskIdentity {
		get {
			return m_identity;
		}
	}

	public virtual byte[] Psk {
		get {
			return Arrays.Clone(m_psk);
		}
	}
}
