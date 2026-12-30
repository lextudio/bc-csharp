namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial class CramerShoupPrivateKeyParameters : CramerShoupKeyParameters {
	private BigInteger x1;

	private BigInteger x2;

	private BigInteger y1;

	private BigInteger y2;

	private BigInteger z;

	// Z_p
	private CramerShoupPublicKeyParameters pk;

	// public key
	public CramerShoupPrivateKeyParameters(CramerShoupParameters @params, BigInteger x1, BigInteger x2, BigInteger y1, BigInteger y2, BigInteger z) : base(true, @params) {
		this.x1 = x1;
		this.x2 = x2;
		this.y1 = y1;
		this.y2 = y2;
		this.z = z;
	}

	public virtual BigInteger GetX1() {
		return x1;
	}

	public virtual BigInteger GetX2() {
		return x2;
	}

	public virtual BigInteger GetY1() {
		return y1;
	}

	public virtual BigInteger GetY2() {
		return y2;
	}

	public virtual BigInteger GetZ() {
		return z;
	}

	public virtual void SetPk(CramerShoupPublicKeyParameters pk) {
		this.pk = pk;
	}

	public virtual CramerShoupPublicKeyParameters GetPk() {
		return pk;
	}

	public override int GetHashCode() {
		return x1.GetHashCode() ^ x2.GetHashCode() ^ y1.GetHashCode() ^ y2.GetHashCode() ^ z.GetHashCode() ^ base.GetHashCode();
	}

	public override bool Equals(object obj) {
		if (!(obj is CramerShoupPrivateKeyParameters)) {
			return false;
		}
		CramerShoupPrivateKeyParameters other = (CramerShoupPrivateKeyParameters)obj;
		return other.GetX1().Equals(this.x1) && other.GetX2().Equals(this.x2) && other.GetY1().Equals(this.y1) && other.GetY2().Equals(this.y2) && other.GetZ().Equals(this.z) && base.Equals(obj);
	}
}
