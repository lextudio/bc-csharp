namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using Fp12 = Org.BouncyCastle.Math.EC.Sm9.Fp12;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9Engine = Org.BouncyCastle.Crypto.Engines.Sm9Engine;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9Sm3 = Org.BouncyCastle.Crypto.Generators.Sm9Sm3;
using Sm9g2Point = Org.BouncyCastle.Math.EC.Sm9.Sm9g2Point;
using Sm9kemGenerator = Org.BouncyCastle.Crypto.Kems.Sm9kemGenerator;

/// <summary>
/// SM9 encryption master public key P_pub-e = [ke]P1, a point of G1
/// (GM/T 0044.4-2016). Note the group roles are swapped relative to signature:
/// the encryption master public key lives in G1 and users' keys in G2.
/// </summary>
public partial class Sm9EncMasterPublicKeyParameters : AsymmetricKeyParameter {
	private readonly ECPoint pPube;

	// e(P_pub-e, P2), computed on first use - see pairingWithP2()
	private volatile Fp12 pairingWithP2;

	internal Sm9EncMasterPublicKeyParameters(ECPoint pPube) : base(false) {
		this.pPube = pPube;
	}

	/// <summary>
	/// The encryption public key of the user identified by <c>identity</c>: the recipient key
	/// a sender encapsulates to (or encrypts to), formed from this master public key and
	/// the identity under the encryption hid 0x03 (GM/T 0044.4). It is derived from the
	/// published master public key alone, so any sender can construct it without KGC
	/// interaction.
	/// </summary>
	public virtual Sm9EncPublicKeyParameters GetUserPublicKey(byte[] identity) {
		return new Sm9EncPublicKeyParameters(this, identity);
	}

	/// <summary>
	/// The public key of the user identified by <c>identity</c> under an explicit hid -
	/// use when the KGC's published hid differs from the encryption default
	/// <see cref="Sm9EncMasterPrivateKeyParameters.Hid"/>. Any one byte is a legal hid;
	/// <c>0x03</c> and <c>0x02</c> are the values the GM/T 0044 worked examples
	/// publish for the encryption and key-exchange functions.
	/// </summary>
	/// <remarks>
	/// A key under <see cref="Sm9EncMasterPrivateKeyParameters.HidExchange"/> names a key-exchange
	/// peer: <see cref="Sm9Engine"/> and
	/// <see cref="Sm9kemGenerator"/> refuse to encrypt or encapsulate to
	/// it, since no decryption or decapsulation key can be derived under that hid.
	/// </remarks>
	public virtual Sm9EncPublicKeyParameters GetUserPublicKey(byte[] identity, byte hid) {
		return new Sm9EncPublicKeyParameters(this, identity, hid);
	}

	/// <summary>
	/// Q = [H1(identity||hid, N)]P1 + P_pub-e, the recipient's public key point in G1,
	/// using the encryption hid (0x03).
	/// </summary>
	public virtual ECPoint RecipientPoint(byte[] identity) {
		return RecipientPoint(identity, Sm9EncMasterPrivateKeyParameters.Hid);
	}

	/// <summary>
	/// Q = [H1(identity||hid, N)]P1 + P_pub-e for an explicit hid (0x03 encryption,
	/// 0x02 key exchange).
	/// </summary>
	/// <remarks>
	/// Encryption, encapsulation and the key exchange do not form Q: they form its multiple by their
	/// ephemeral through <see cref="Sm9EncMasterPublicKeyParameters.MultiplyRecipientPoint"/>.
	/// </remarks>
	public virtual ECPoint RecipientPoint(byte[] identity, byte hid) {
		Sm9SigPrivateKeyParameters.CheckContext(this, identity);
		BigInteger h1 = Sm9Sm3.H1(Arrays.Append(identity, hid), Sm9Curve.N);
		// [h1]P1 through the fixed-point comb, over the table P1 keeps once it is built, where
		// ECPoint.multiply doubles once for each bit of h1
		ECPoint q = (new FixedPointCombMultiplier()).Multiply(Sm9Curve.P1, h1).Add(pPube).Normalize();
		if (q.IsInfinity) {
			// [H1(identity || hid, N)]P1 = -P_pub-e, which is H1(identity || hid, N) = -ke mod N
			// and so t1 = 0 in the KGC's own derivation: the identity that reaches this point is
			// exactly the one no user key can be derived for, and the KGC refuses it with the
			// same message. Reached through an otherwise valid master public key - the infinity
			// guard there is on P_pub-e, not on this per-identity value - it used to leave the
			// sender with a NullPointerException out of the pairing instead.
			throw new System.ArgumentException("SM9 encryption master key must be regenerated for this identity");
		}
		return q;
	}

	/// <summary>
	/// [r]Q for Q = [H1(identity||hid, N)]P1 + P_pub-e, the point <see cref="Sm9EncMasterPublicKeyParameters.RecipientPoint"/>
	/// gives, and a secret r in [1, N-1]: the C1 = [r]Q_B that encryption and encapsulation send
	/// (GM/T 0044.4-2016), and the R = [r]Q_peer the key exchange sends (GM/T 0044.3-2016). Q is not
	/// formed: [r]Q is formed as [r h1 mod N]P1 + [r]P_pub-e, the product r h1 by
	/// <see cref="BigIntegers.ModMult"/>, in the same steps whatever r is, and the sum by
	/// <see cref="Sm9Curve.SumOfTwoMultipliesSecure"/>, one comb over P1's table and P_pub-e's, each
	/// thirty-two multiples of the point and their doubles, 4 KB. P_pub-e's is made the first time
	/// this key is multiplied and kept with it, as the powers of <see cref="Sm9EncMasterPublicKeyParameters.PairingWithP2"/> are, so that
	/// a sender holding one master public key for many recipients, and a party to many exchanges,
	/// makes it once.
	/// </summary>
	/// <param name="identity">the recipient's or the peer's identity.</param>
	/// <param name="hid">the hid Q is formed under.</param>
	/// <param name="r">the ephemeral, in [1, N-1].</param>
	/// <returns>[r]Q, in affine coordinates.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if r is not in [1, N-1], or if Q is the point at infinity,
	/// as recipientPoint refuses it: [r]Q is then at infinity as well, and it is for no other Q.
	/// </remarks>
	public virtual ECPoint MultiplyRecipientPoint(byte[] identity, byte hid, BigInteger r) {
		Sm9SigPrivateKeyParameters.CheckContext(this, identity);
		if (r == null || r.Signum() <= 0 || r.CompareTo(Sm9Curve.N) >= 0) {
			throw new System.ArgumentException("SM9 ephemeral r must be in [1, N-1]");
		}
		BigInteger h1 = Sm9Sm3.H1(Arrays.Append(identity, hid), Sm9Curve.N);
		ECPoint c = Sm9Curve.SumOfTwoMultipliesSecure(Sm9Curve.P1, BigIntegers.ModMult(Sm9Curve.N, r, h1), pPube, r).Normalize();
		if (c.IsInfinity) {
			// [r]Q is the point at infinity exactly when Q is, N being prime and r not a multiple of
			// it: the identity recipientPoint refuses, for which no user key can be derived, refused
			// in the same terms
			throw new System.ArgumentException("SM9 encryption master key must be regenerated for this identity");
		}
		return c;
	}

	/// <summary>
	/// g = e(P_pub-e, P2), the fixed pairing value used by both encapsulation and
	/// encryption.
	/// </summary>
	/// <remarks>
	/// It depends on this key alone, which is immutable, so it is computed once and kept: it is the
	/// costliest single step of an encryption, an encapsulation or a key exchange, and a sender
	/// holds one master public key for many of them. It involves no secret, so it is computed as
	/// verification's pairings are, through <see cref="Sm9Pairing.MultiPair"/>, over the lines of P2's
	/// Miller loop, which P2 keeps, where <see cref="Sm9Pairing.Pairing"/>, which is for a private key,
	/// would compute them afresh from a random representative of P2 and give its final
	/// exponentiation a random factor. Two threads asking for it first may both compute it, and get
	/// equal values. Encryption, encapsulation and the key exchange raise it to each ephemeral
	/// through <see cref="Fp12.PowSecureFixedBase"/>, which keeps sixty-four powers of it with it, 24 KB,
	/// once the first of them has made them.
	/// </remarks>
	public virtual Fp12 PairingWithP2() {
		Fp12 g = pairingWithP2;
		if (g == null) {
			g = Sm9Pairing.MultiPair(new ECPoint[] { pPube }, new Sm9g2Point[] { Sm9Curve.P2 });
			pairingWithP2 = g;
		}
		return g;
	}

	/// <summary>
	/// The master public key point P_pub-e of G1 in uncompressed form
	/// (0x04 || x || y, 65 bytes).
	/// </summary>
	public virtual byte[] Encoded {
		get {
			return pPube.GetEncoded(false);
		}
	}

	public static Sm9EncMasterPublicKeyParameters FromEncoded(byte[] enc) {
		ECPoint pPube = Sm9Curve.G1FromUncompressed(enc);
		if (pPube.IsInfinity) {
			// [ke]P1 for ke in [1, N-1] never is; and e(P_pub-e, P2) would be the identity for it, making
			// every key encrypted or encapsulated to it a function of public values alone
			throw new System.ArgumentException("SM9 encryption master public key cannot be the point at infinity");
		}
		return new Sm9EncMasterPublicKeyParameters(pPube);
	}
}
