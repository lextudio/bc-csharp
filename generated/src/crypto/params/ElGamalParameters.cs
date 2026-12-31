namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class ElGamalParameters : ICipherParameters {
	private BigInteger g;

	private BigInteger p;

	private int l;

	public ElGamalParameters(BigInteger p, BigInteger g) : this(p, g, 0) {
	}

	public ElGamalParameters(BigInteger p, BigInteger g, int l) {
		this.g = g;
		this.p = p;
		this.l = l;
	}

	public virtual BigInteger P {
		get {
			return p;
		}
	}

	/// <summary>return the generator - g</summary>
	public virtual BigInteger G {
		get {
			return g;
		}
	}

	/// <summary>return private value limit - l</summary>
	public virtual int L {
		get {
			return l;
		}
	}

	public override bool Equals(object obj) {
		if (!(obj is ElGamalParameters)) {
			return false;
		}
		ElGamalParameters pm = (ElGamalParameters)obj;
		return pm.P.Equals(p) && pm.G.Equals(g) && pm.L == l;
	}

	public override int GetHashCode() {
		return (P.GetHashCode() ^ G.GetHashCode()) + l;
	}
}
