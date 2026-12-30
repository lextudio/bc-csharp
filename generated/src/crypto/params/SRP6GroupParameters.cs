namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial class Srp6GroupParameters {
	private BigInteger n_;

	private BigInteger g;

	public Srp6GroupParameters(BigInteger N, BigInteger g) {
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
