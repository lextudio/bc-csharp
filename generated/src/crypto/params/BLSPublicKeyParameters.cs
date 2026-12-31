namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Bls12_381BasicScheme = Org.BouncyCastle.Crypto.Bls.Bls12_381BasicScheme;
using Bls12_381Serialization = Org.BouncyCastle.Crypto.Bls.Bls12_381Serialization;
using BlsSigner = Org.BouncyCastle.Crypto.Signers.BlsSigner;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>
/// Public-key parameters for a BLS signature scheme. The underlying point
/// lives on the suite-specific G1 curve (BLS12-381 G1 today; further BLS
/// families add curves in the future).
/// </summary>
/// <remarks>
/// <para>
/// Constructor invariant. Construction runs the full
/// draft-irtf-cfrg-bls-signature sec. 2.5 <c>KeyValidate</c> (on-curve +
/// prime-order subgroup + non-identity) on the supplied point and rejects
/// anything that fails. Callers and downstream consumers can therefore
/// rely on the type itself as the validation boundary — once an instance
/// exists, the point is a valid BLS public key, and verify-time code
/// (e.g. <see cref="BlsSigner.VerifySignature">BLSSigner.verifySignature</see>) does not need to redo the ~128-bit
/// GLV-shortened subgroup-membership scalar multiplication on every call.
/// </para><para>
/// The validation cost is the same as a single verify call's previous
/// pre-pairing keyValidate step, paid once at construction instead of N
/// times for N verifies under the same key. Callers that deserialize
/// public keys from untrusted bytes typically run
/// <see cref="Bls12_381Serialization.DecompressG1">decompressG1</see> immediately
/// before constructing this object; that decompression does not subgroup
/// check, so the constructor is the place where the prime-order check
/// happens.</para>
/// </remarks>
public partial class BlsPublicKeyParameters : BlsKeyParameters {
	private readonly ECPoint publicPoint;

	public BlsPublicKeyParameters(BlsParameters @params, ECPoint publicPoint) : base(false, @params) {
		if (publicPoint == null) {
			throw new System.ArgumentException("publicPoint must not be null");
		}
		ECPoint normalised = publicPoint.Normalize();
		// KeyValidate per draft-irtf-cfrg-bls-signature sec. 2.5: rejects
		// identity, off-curve points (curve equation), and points in
		// E(Fp) \ G1 (subgroup check). This is the invariant the class
		// promises downstream — see the class javadoc.
		if (!Bls12_381BasicScheme.KeyValidate(normalised)) {
			throw new System.ArgumentException("invalid BLS public key: must be a non-identity point in the prime-order G1 subgroup");
		}
		this.publicPoint = normalised;
	}

	/// <value>the G1 public-key point.</value>
	public virtual ECPoint PublicPoint {
		get {
			return publicPoint;
		}
	}

	/// <value>
	/// the Zcash-format compressed G1 encoding (48 bytes), matching
	/// the <c>point_to_pubkey</c> encoding used by Eth2 and IETF
	/// draft-irtf-cfrg-bls-signature.
	/// </value>
	public virtual byte[] Encoded {
		get {
			return Bls12_381Serialization.CompressG1(publicPoint);
		}
	}
}
