namespace Org.BouncyCastle.Crypto.Agreement.Owl;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Schnorr non-interactive zero-knowledge proof over an elliptic curve, as used in the Owl key
/// exchange. The {(V, r)} pair follows the RFC 8235 §3.2 EC-Schnorr-Signature encoding: prover
/// picks ephemeral v in [1, n-1], publishes commitment V = [v]G alongside response r = v - d*c
/// mod n, where d is the prover's private key and c is the challenge hash. The verifier
/// recomputes c and checks V == [r]G + [c]X.
/// </summary>
public partial class ECSchnorrZkp {
	/// <summary>The value of V = G x [v].</summary>
	private readonly ECPoint V;

	/// <summary>The value of r = v - d * c mod n</summary>
	private readonly BigInteger r;

	/// <summary>Constructor for ECSchnorrZKP</summary>
	/// <param name="V">Prover's commitment V = G x [v]</param>
	/// <param name="r">Prover's response r to a challenge c, r = v - d * c mod n</param>
	public ECSchnorrZkp(ECPoint V, BigInteger r) {
		this.V = V;
		this.r = r;
	}

	/// <summary>
	/// Get the prover's commitment V = G x [v] where G is a base point on the elliptic curve and v is an ephemeral secret
	/// </summary>
	/// <returns>The prover's commitment</returns>
	public virtual ECPoint GetV() {
		return V;
	}

	/// <summary>
	/// Get the prover's response r to the challenge c, r = v - d * c mod n where d is the prover's private key
	/// </summary>
	/// <returns>The prover's response</returns>
	public virtual BigInteger Getr() {
		return r;
	}
}
