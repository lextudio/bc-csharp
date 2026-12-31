namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

/// <summary>Carrier class for SRP-6 group parameters.</summary>
public partial class Srp6Group {
	private BigInteger n_;

	private BigInteger g;

	/// <summary>Base constructor.</summary>
	/// <param name="N">the N value.</param>
	/// <param name="g">the g value.</param>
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
