namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using Properties = Org.BouncyCastle.Utilities.Properties;

public partial class DsaPublicKeyParameters : DsaKeyParameters {
	private static readonly BigInteger ONE = BigInteger.ValueOf(1);

	private static readonly BigInteger TWO = BigInteger.ValueOf(2);

	private BigInteger y;

	public DsaPublicKeyParameters(BigInteger y, DsaParameters @params) : base(false, @params) {
		this.y = Validate(y, @params);
	}

	private BigInteger Validate(BigInteger y, DsaParameters @params) {
		if (@params != null) {
			// Bound the modulus size before the super-linear modPow below, so a crafted oversized
			// p cannot turn key import into a CPU-exhaustion DoS (cf. RSA modulus cap).
			int maxBitLength = Properties.AsInteger(Properties.DsaMaxSize, 16384);
			if (@params.P.BitLength() > maxBitLength) {
				throw new System.ArgumentException("DSA modulus out of range");
			}
			// q divides p - 1, and bounding it bounds the cost of the modPow below
			if (@params.Q.Signum() <= 0 || @params.Q.CompareTo(@params.P) >= 0) {
				throw new System.ArgumentException("DSA subgroup order out of range");
			}
			if (TWO.CompareTo(y) <= 0 && @params.P.Subtract(TWO).CompareTo(y) >= 0 && ONE.Equals(y.ModPow(@params.Q, @params.P))) {
				return y;
			}
			throw new System.ArgumentException("y value does not appear to be in correct group");
		}
		else {
			return y;
			// we can't validate without params, fortunately we can't use the key either...
		}
	}

	public virtual BigInteger Y {
		get {
			return y;
		}
	}
}
