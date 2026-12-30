namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Basic config for SRP.
 */
public partial class TlsSrpConfig {
	protected BigInteger[] m_explicitNG;

	/*
	 * Return the (N, g) values used in SRP-6.
	 *
	 * @return (N, g) as a BigInteger array (N=[0], g=[1]).
	 */
	public virtual BigInteger[] GetExplicitNG() {
		return (BigInteger[])((BigInteger[])m_explicitNG.Clone());
	}

	/*
	 * Set the (N, g) values used for SRP-6.
	 *
	 * @param explicitNG (N, g) as a BigInteger array (N=[0], g=[1]).
	 */
	public virtual void SetExplicitNG(BigInteger[] explicitNG) {
		this.m_explicitNG = (BigInteger[])((BigInteger[])explicitNG.Clone());
	}
}
