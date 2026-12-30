namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial class CramerShoupPublicKeyParameters : CramerShoupKeyParameters {
	private BigInteger c;

	private BigInteger d;

	private BigInteger h;

	// public key group elements
	public CramerShoupPublicKeyParameters(CramerShoupParameters @params, BigInteger c, BigInteger d, BigInteger h) : base(false, @params) {
		this.c = c;
		this.d = d;
		this.h = h;
	}

	public virtual BigInteger GetC() {
		return c;
	}

	public virtual BigInteger GetD() {
		return d;
	}

	public virtual BigInteger GetH() {
		return h;
	}

	public override int GetHashCode() {
		return c.GetHashCode() ^ d.GetHashCode() ^ h.GetHashCode() ^ base.GetHashCode();
	}

	public override bool Equals(object obj) {
		if (!(obj is CramerShoupPublicKeyParameters)) {
			return false;
		}
		CramerShoupPublicKeyParameters other = (CramerShoupPublicKeyParameters)obj;
		return other.GetC().Equals(c) && other.GetD().Equals(d) && other.GetH().Equals(h) && base.Equals(obj);
	}
}
