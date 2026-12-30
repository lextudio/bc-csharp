namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Properties = Org.BouncyCastle.Utilities.Properties;

public partial class ElGamalPublicKeyParameters : ElGamalKeyParameters {
	private BigInteger y;

	public ElGamalPublicKeyParameters(BigInteger y, ElGamalParameters @params) : base(false, @params) {
		// ElGamal shares the DH modulus cap: an operation's cost grows with the size of p
		if (@params != null && @params.P.BitLength() > Properties.AsInteger(Properties.DHMaxSize, 16384)) {
			throw new System.ArgumentException("ElGamal modulus out of range");
		}
		this.y = y;
	}

	public virtual BigInteger Y {
		get {
			return y;
		}
	}

	public override int GetHashCode() {
		return y.GetHashCode() ^ base.GetHashCode();
	}

	public override bool Equals(object obj) {
		if (!(obj is ElGamalPublicKeyParameters)) {
			return false;
		}
		ElGamalPublicKeyParameters other = (ElGamalPublicKeyParameters)obj;
		return other.Y.Equals(y) && base.Equals(obj);
	}
}
