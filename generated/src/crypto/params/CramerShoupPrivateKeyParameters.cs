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

	public virtual BigInteger X1 {
		get {
			return x1;
		}
	}

	public virtual BigInteger X2 {
		get {
			return x2;
		}
	}

	public virtual BigInteger Y1 {
		get {
			return y1;
		}
	}

	public virtual BigInteger Y2 {
		get {
			return y2;
		}
	}

	public virtual BigInteger Z {
		get {
			return z;
		}
	}

	public virtual CramerShoupPublicKeyParameters Pk {
		get {
			return pk;
		}
		set {
			this.pk = value;
		}
	}

	public override int GetHashCode() {
		return x1.GetHashCode() ^ x2.GetHashCode() ^ y1.GetHashCode() ^ y2.GetHashCode() ^ z.GetHashCode() ^ base.GetHashCode();
	}

	public override bool Equals(object obj) {
		if (!(obj is CramerShoupPrivateKeyParameters)) {
			return false;
		}
		CramerShoupPrivateKeyParameters other = (CramerShoupPrivateKeyParameters)obj;
		return other.X1.Equals(this.x1) && other.X2.Equals(this.x2) && other.Y1.Equals(this.y1) && other.Y2.Equals(this.y2) && other.Z.Equals(this.z) && base.Equals(obj);
	}
}
