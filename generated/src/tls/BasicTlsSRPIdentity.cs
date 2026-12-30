namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * A basic SRP Identity holder.
 */
public partial class BasicTlsSrpIdentity : TlsSrpIdentity {
	protected byte[] m_identity;

	protected byte[] m_password;

	public BasicTlsSrpIdentity(byte[] identity, byte[] password) {
		this.m_identity = Arrays.Clone(identity);
		this.m_password = Arrays.Clone(password);
	}

	public BasicTlsSrpIdentity(string identity, string password) {
		this.m_identity = Strings.ToUtf8ByteArray(identity);
		this.m_password = Strings.ToUtf8ByteArray(password);
	}

	public virtual byte[] GetSrpIdentity() {
		return m_identity;
	}

	public virtual byte[] GetSrpPassword() {
		return m_password;
	}
}
