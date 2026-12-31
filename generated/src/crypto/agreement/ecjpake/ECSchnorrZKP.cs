namespace Org.BouncyCastle.Crypto.Agreement.Ecjpake;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>Package protected class containing zero knowledge proof, for an EC J-PAKE exchange.</summary>
/// <remarks>
/// <para>
/// This class encapsulates the values involved in the Schnorr
/// zero-knowledge proof used in the EC J-PAKE protocol.
/// </para><para></para>
/// </remarks>
public partial class ECSchnorrZkp {
	/// <summary>The value of V = G x [v].</summary>
	private readonly ECPoint V;

	/// <summary>The value of r = v - d * c mod n</summary>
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
