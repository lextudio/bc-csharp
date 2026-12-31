namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Srp6Group = Org.BouncyCastle.Tls.Crypto.Srp6Group;
using Srp6StandardGroups = Org.BouncyCastle.Tls.Crypto.Srp6StandardGroups;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

public partial class DefaultTlsSrpConfigVerifier : ITlsSrpConfigVerifier {
	private static readonly Vector<object> DEFAULT_GROUPS;

	// Vector is (SRP6Group)
	protected readonly Vector<object> m_groups;

	/// <summary>Accept only the group parameters specified in RFC 5054 Appendix A.</summary>
	public DefaultTlsSrpConfigVerifier() : this(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.Crypto.Srp6Group>(DEFAULT_GROUPS)) {
	}

	/// <summary>Specify a custom set of acceptable group parameters.</summary>
	/// <param name="groups">a <c>Vector</c> of acceptable <see cref="Srp6Group"/>.</param>
	public DefaultTlsSrpConfigVerifier(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.Crypto.Srp6Group> groups) {
		Vector<object> groups_ = Org.BouncyCastle.Sharpen.NetCollections.From(groups, (Vector<object>)null);
		this.m_groups = new Vector<object>(groups_);
	}

	public virtual bool Accept(TlsSrpConfig srpConfig) {
		for (int i = 0; i < m_groups.Size(); ++i) {
			if (AreGroupsEqual(srpConfig, (Srp6Group)m_groups.ElementAt(i))) {
				return true;
			}
		}
		return false;
	}

	protected virtual bool AreGroupsEqual(TlsSrpConfig a, Srp6Group b) {
		BigInteger[] ng = a.ExplicitNG;
		return AreParametersEqual(ng[0], b.N) && AreParametersEqual(ng[1], b.G);
	}

	protected virtual bool AreParametersEqual(BigInteger a, BigInteger b) {
		return a == b || a.Equals(b);
	}

	static DefaultTlsSrpConfigVerifier() {
		DEFAULT_GROUPS = new Vector<object>();
		{
			DEFAULT_GROUPS.AddElement(Srp6StandardGroups.rfc5054_1024);
			DEFAULT_GROUPS.AddElement(Srp6StandardGroups.rfc5054_1536);
			DEFAULT_GROUPS.AddElement(Srp6StandardGroups.rfc5054_2048);
			DEFAULT_GROUPS.AddElement(Srp6StandardGroups.rfc5054_3072);
			DEFAULT_GROUPS.AddElement(Srp6StandardGroups.rfc5054_4096);
			DEFAULT_GROUPS.AddElement(Srp6StandardGroups.rfc5054_6144);
			DEFAULT_GROUPS.AddElement(Srp6StandardGroups.rfc5054_8192);
		}
	}
}
