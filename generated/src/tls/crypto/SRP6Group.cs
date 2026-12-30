namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/*
 * Carrier class for SRP-6 group parameters.
 */
public partial class Srp6Group {
	private BigInteger n_;

	private BigInteger g;

	/*
	 * Base constructor.
	 *
	 * @param N the N value.
	 * @param g the g value.
	 */
	public Srp6Group(BigInteger N, BigInteger g) {
		this.n_ = N;
		this.g = g;
	}

	public virtual BigInteger G {
		get {
			return g;
		}
	}

	public virtual BigInteger N {
		get {
			return n_;
		}
	}
}
