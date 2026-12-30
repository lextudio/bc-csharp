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
		return (pm.GetP().Equals(p) && pm.GetG1().Equals(g1) && pm.GetG2().Equals(g2));
	}

	public override int GetHashCode() {
		return GetP().GetHashCode() ^ GetG1().GetHashCode() ^ GetG2().GetHashCode();
	}

	public virtual BigInteger GetG1() {
		return g1;
	}

	public virtual BigInteger GetG2() {
		return g2;
	}

	public virtual BigInteger GetP() {
		return p;
	}

	public virtual IDigest GetH() {
		return (IDigest)((IMemoable)H).Copy();
	}
}
