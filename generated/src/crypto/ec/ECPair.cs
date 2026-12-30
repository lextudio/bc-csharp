namespace Org.BouncyCastle.Crypto.EC;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

public partial class ECPair {
	private readonly ECPoint x;

	private readonly ECPoint y;

	public ECPair(ECPoint x, ECPoint y) {
		this.x = x;
		this.y = y;
	}

	public virtual ECPoint GetX() {
		return x;
	}

	public virtual ECPoint GetY() {
		return y;
	}

	public virtual bool Equals(ECPair other) {
		return other.GetX().Equals(GetX()) && other.GetY().Equals(GetY());
	}

	public override bool Equals(object other) {
		return other is ECPair ? Equals((ECPair)other) : false;
	}

	public override int GetHashCode() {
		return x.GetHashCode() + 37 * y.GetHashCode();
	}
}
