namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Package protected class containing zero knowledge proof, for an EC J-PAKE exchange.
 * <p>
 * This class encapsulates the values involved in the Schnorr
 * zero-knowledge proof used in the EC J-PAKE protocol.
 * <p>
 */
public partial class ECSchnorrZkp {
	/*
	 * The value of V = G x [v].
	 */
	private readonly ECPoint V;

	/*
	 * The value of r = v - d * c mod n
	 */
	private readonly BigInteger r;

	internal ECSchnorrZkp(ECPoint V, BigInteger r) {
		this.V = V;
		this.r = r;
	}

	public virtual ECPoint GetV() {
		return V;
	}

	public virtual BigInteger Getr() {
		return r;
	}
}
