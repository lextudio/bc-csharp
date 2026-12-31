namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;

public partial class CramerShoupParameters : ICipherParameters {
	private BigInteger p;

	// prime order of G
	private BigInteger g1;

	private BigInteger g2;

	// generate G
	private IDigest H;

	// hash function
	public CramerShoupParameters(BigInteger p, BigInteger g1, BigInteger g2, IDigest H) {
		this.p = p;
		this.g1 = g1;
		this.g2 = g2;
		this.H = (IDigest)((IMemoable)H).Copy();
		this.H.Reset();
	}

	public override bool Equals(object obj) {
		if (!(obj is CramerShoupParameters)) {
			return false;
		}
		CramerShoupParameters pm = (CramerShoupParameters)obj;
		return (pm.P.Equals(p) && pm.G1.Equals(g1) && pm.G2.Equals(g2));
	}

	public override int GetHashCode() {
		return P.GetHashCode() ^ G1.GetHashCode() ^ G2.GetHashCode();
	}

	public virtual BigInteger G1 {
		get {
			return g1;
		}
	}

	public virtual BigInteger G2 {
		get {
			return g2;
		}
	}

	public virtual BigInteger P {
		get {
			return p;
		}
	}

	public virtual IDigest GetH() {
		return (IDigest)((IMemoable)H).Copy();
	}
}
