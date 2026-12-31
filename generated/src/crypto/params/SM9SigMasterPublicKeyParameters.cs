namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Fp12 = Org.BouncyCastle.Math.EC.Sm9.Fp12;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9g2Point = Org.BouncyCastle.Math.EC.Sm9.Sm9g2Point;

/// <summary>
/// SM9 signature master public key P_pub-s = [ks]P2, a point of G2
/// (GM/T 0044.2-2016). Held by verifiers and used to derive users' public keys
/// from their identities.
/// </summary>
public partial class Sm9SigMasterPublicKeyParameters : AsymmetricKeyParameter {
	private readonly Sm9g2Point pPub;

	// e(P1, P_pub-s), computed on first use - see pairingWithP1()
	private volatile Fp12 pairingWithP1;

	internal Sm9SigMasterPublicKeyParameters(Sm9g2Point pPub) : base(false) {
		this.pPub = pPub;
	}

	public virtual Sm9g2Point PointG2 {
		get {
			return pPub;
		}
	}

	/// <summary>
	/// g = e(P1, P_pub-s), the fixed pairing value signing raises to its nonce. Verification does
	/// not use it: it takes its w' as a single product of pairings, through
	/// <see cref="Sm9Pairing.MultiPair"/>.
	/// </summary>
	/// <remarks>
	/// It depends on this key alone, which is immutable, so it is computed once and kept, as
	/// <see cref="Sm9EncMasterPublicKeyParameters.PairingWithP2"/> keeps its counterpart: signing would
	/// otherwise pay a pairing for it every time. It involves no secret, so it is computed as its
	/// counterpart is, through <see cref="Sm9Pairing.MultiPair"/>, over the lines of P_pub-s's Miller loop,
	/// which P_pub-s keeps, as it keeps them for verification. Two threads asking for it first may
	/// both compute it, and get equal values. Signing raises it to each nonce through
	/// <see cref="Fp12.PowSecureFixedBase"/>, which keeps sixty-four powers of it with it, 24 KB, once the
	/// first signature has made them.
	/// </remarks>
	public virtual Fp12 PairingWithP1() {
		Fp12 g = pairingWithP1;
		if (g == null) {
			g = Sm9Pairing.MultiPair(new ECPoint[] { Sm9Curve.P1 }, new Sm9g2Point[] { pPub });
			pairingWithP1 = g;
		}
		return g;
	}

	/// <summary>
	/// The master public key point P_pub-s of G2 in uncompressed form
	/// (0x04 || x || y, 129 bytes).
	/// </summary>
	public virtual byte[] Encoded {
		get {
			return pPub.Encoded;
		}
	}

	public static Sm9SigMasterPublicKeyParameters FromEncoded(byte[] enc) {
		return new Sm9SigMasterPublicKeyParameters(Sm9g2Point.Decode(enc));
	}
}
