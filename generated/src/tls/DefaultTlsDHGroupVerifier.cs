namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DHGroup = Org.BouncyCastle.Tls.Crypto.DHGroup;
using DHStandardGroups = Org.BouncyCastle.Tls.Crypto.DHStandardGroups;

public partial class DefaultTlsDHGroupVerifier : ITlsDHGroupVerifier {
	public static readonly int DefaultMinimumPrimeBits = 2048;

	private static readonly Vector<object> DEFAULT_GROUPS;

	private static void AddDefaultGroup(DHGroup dhGroup) {
		DEFAULT_GROUPS.AddElement(dhGroup);
	}

	// Vector is (DHGroup)
	protected Vector<object> m_groups;

	protected int m_minimumPrimeBits;

	/// <summary>
	/// Accept named groups and various standard DH groups with 'P' at least <see cref="DefaultTlsDHGroupVerifier.DefaultMinimumPrimeBits"/> bits.
	/// </summary>
	public DefaultTlsDHGroupVerifier() : this(DefaultMinimumPrimeBits) {
	}

	/// <summary>
	/// Accept named groups and various standard DH groups with 'P' at least the specified number of bits.
	/// </summary>
	public DefaultTlsDHGroupVerifier(int minimumPrimeBits) : this(Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Tls.Crypto.DHGroup>(DEFAULT_GROUPS), minimumPrimeBits) {
	}

	/// <summary>
	/// Accept named groups and a custom set of group parameters, subject to a minimum bitlength for 'P'.
	/// </summary>
	/// <param name="groups">a <c>Vector</c> of acceptable <see cref="DHGroup"/>s.</param>
	public DefaultTlsDHGroupVerifier(System.Collections.Generic.IList<global::Org.BouncyCastle.Tls.Crypto.DHGroup> groups, int minimumPrimeBits) {
		Vector<object> groups_ = Org.BouncyCastle.Sharpen.NetCollections.From(groups, (Vector<object>)null);
		this.m_groups = new Vector<object>(groups_);
		this.m_minimumPrimeBits = minimumPrimeBits;
	}

	public virtual bool Accept(DHGroup dhGroup) {
		return CheckMinimumPrimeBits(dhGroup) && CheckGroup(dhGroup);
	}

	public virtual int MinimumPrimeBits {
		get {
			return m_minimumPrimeBits;
		}
	}

	protected virtual bool AreGroupsEqual(DHGroup a, DHGroup b) {
		return a == b || (AreParametersEqual(a.P, b.P) && AreParametersEqual(a.G, b.G));
	}

	protected virtual bool AreParametersEqual(BigInteger a, BigInteger b) {
		return a == b || a.Equals(b);
	}

	protected virtual bool CheckGroup(DHGroup dhGroup) {
		for (int i = 0; i < m_groups.Size(); ++i) {
			if (AreGroupsEqual(dhGroup, (DHGroup)m_groups.ElementAt(i))) {
				return true;
			}
		}
		return false;
	}

	protected virtual bool CheckMinimumPrimeBits(DHGroup dhGroup) {
		return dhGroup.P.BitLength() >= MinimumPrimeBits;
	}

	static DefaultTlsDHGroupVerifier() {
		DEFAULT_GROUPS = new Vector<object>();
		{
			/*
			 * These 10 standard groups are those specified in NIST SP 800-56A Rev. 3 Appendix D. Make
			 * sure to consider the impact on BCJSSE's FIPS mode and/or usage with the BCFIPS provider
			 * before modifying this list.
			 */
			AddDefaultGroup(DHStandardGroups.rfc3526_2048);
			AddDefaultGroup(DHStandardGroups.rfc3526_3072);
			AddDefaultGroup(DHStandardGroups.rfc3526_4096);
			AddDefaultGroup(DHStandardGroups.rfc3526_6144);
			AddDefaultGroup(DHStandardGroups.rfc3526_8192);
			AddDefaultGroup(DHStandardGroups.rfc7919_ffdhe2048);
			AddDefaultGroup(DHStandardGroups.rfc7919_ffdhe3072);
			AddDefaultGroup(DHStandardGroups.rfc7919_ffdhe4096);
			AddDefaultGroup(DHStandardGroups.rfc7919_ffdhe6144);
			AddDefaultGroup(DHStandardGroups.rfc7919_ffdhe8192);
		}
	}
}
