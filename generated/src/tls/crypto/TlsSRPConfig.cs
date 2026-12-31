namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>Basic config for SRP.</summary>
public partial class TlsSrpConfig {
	protected BigInteger[] m_explicitNG;

	/// <summary>Return the (N, g) values used in SRP-6.</summary>
	/// <value>(N, g) as a BigInteger array (N=[0], g=[1]).</value>
	public virtual BigInteger[] ExplicitNG {
		get {
			return (BigInteger[])((BigInteger[])m_explicitNG.Clone());
		}
		set {
			this.m_explicitNG = (BigInteger[])((BigInteger[])value.Clone());
		}
	}
}
