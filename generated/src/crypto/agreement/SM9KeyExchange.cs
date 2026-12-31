namespace Org.BouncyCastle.Crypto.Agreement;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Fp12 = Org.BouncyCastle.Math.EC.Sm9.Fp12;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9EncPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9EncPrivateKeyParameters;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9Sm3 = Org.BouncyCastle.Crypto.Generators.Sm9Sm3;
using Sm9g2Point = Org.BouncyCastle.Math.EC.Sm9.Sm9g2Point;

/// <summary>The SM9 key exchange protocol (GM/T 0044.3-2016).</summary>
/// <remarks>
/// Usage per party: construct with your own key-exchange private key (derived under
/// the KGC's published hid), the peer's identity, and whether you are the initiator (user A) or
/// responder (user B). Call <see cref="Sm9KeyExchange.GenerateEphemeral"/> to produce your R value,
/// exchange R values, then call <see cref="Sm9KeyExchange.CalculateKey"/> with the peer's R to obtain
/// the shared key. The optional key-confirmation tags are then available via
/// <see cref="Sm9KeyExchange.ResponderConfirmation"/> (S_B) and <see cref="Sm9KeyExchange.InitiatorConfirmation"/>
/// (S_A), until a further <see cref="Sm9KeyExchange.GenerateEphemeral"/> begins another exchange.
/// </remarks>
public partial class Sm9KeyExchange {
	/// <summary>
	/// Draws of the ephemeral r allowed for one exchange. A draw is discarded when it falls outside
	/// [1, N-1], which a draw of N's bit length does with probability under 0.29, so needing this many
	/// in a row has a probability below 2^-220: reaching it means the random source is not producing
	/// usable values rather than that the draws were unlucky.
	/// </summary>
	private const int MAX_REDRAWS = 128;

	private readonly Sm9EncPrivateKeyParameters key;

	private readonly byte[] peerIdentity;

	private readonly bool initiator;

	private BigInteger ephemeralScalar;

	private ECPoint ephemeralPoint;

	// retained after calculateKey for the confirmation tags
	private Fp12 g1;

	private Fp12 g2;

	private Fp12 g3;

	private byte[] identityA;

	private byte[] identityB;

	private byte[] raBytes;

	private byte[] rbBytes;

	public Sm9KeyExchange(Sm9EncPrivateKeyParameters key, byte[] peerIdentity, bool initiator) {
		if (!key.IsExchangeKey) {
			// the exchange pairs de with a peer-supplied point; a key that also
			// decapsulates would hand the peer a pairing oracle on de
			throw new System.ArgumentException("SM9 key exchange requires a key-exchange user key from generateExchangeKey");
		}
		if (peerIdentity == null) {
			throw new System.ArgumentNullException(null, "peerIdentity cannot be null");
		}
		if (peerIdentity.Length == 0) {
			throw new System.ArgumentException("peerIdentity cannot be empty");
		}
		this.key = key;
		// a copy rather than the caller's array: the peer's identity forms Q_peer in
		// generateEphemeral and then goes into Z and both confirmation tags in calculateKey, so a
		// caller that reused its array between the two calls derived a key the peer did not
		this.peerIdentity = Arrays.Clone(peerIdentity);
		this.initiator = initiator;
	}

	/// <summary>
	/// Generate this party's ephemeral value R = [r]Q_peer (a G1 point) and retain
	/// the ephemeral scalar r. Q_peer = [H1(peerIdentity||hid, N)]P1 + P_pub-e, using the
	/// hid this party's own key was derived under - both parties' keys come from
	/// the same KGC, which publishes the hid it chose.
	/// </summary>
	public virtual ECPoint GenerateEphemeral(SecureRandom random) {
		// a new exchange begins, and the confirmation tags of the last one no longer answer for
		// it: they are dropped, so that a tag asked for before this exchange's calculateKey is
		// refused rather than handed over from the exchange before
		g1 = null;
		g2 = null;
		g3 = null;
		identityA = null;
		identityB = null;
		raBytes = null;
		rbBytes = null;
		SecureRandom rand = CryptoServicesRegistrar.GetSecureRandom(random);
		// A1 / B1: r in [1, N-1], drawn and range-checked here rather than by
		// BigIntegers.createRandomInRange, which after a thousand draws out of range falls back to
		// one that cannot fail - for a source that yields only zeros, r = 1
		BigInteger n = Sm9Curve.N;
		BigInteger r;
		int attempt = 0;
		do {
			if (attempt++ == MAX_REDRAWS) {
				throw new System.InvalidOperationException("SM9 key exchange could not draw a usable ephemeral");
			}
			r = BigIntegers.CreateRandomBigInteger(n.BitLength(), rand);
		} while (r.Signum() == 0 || r.CompareTo(n) >= 0);
		// R = [r]Q_peer, formed without forming Q_peer - see multiplyRecipientPoint, which refuses a
		// peer identity whose Q_peer is the point at infinity as recipientPoint does - and kept with r
		// only once it is formed
		ECPoint point = key.MasterPublicKey.MultiplyRecipientPoint(peerIdentity, key.Hid, r);
		ephemeralScalar = r;
		ephemeralPoint = point;
		return ephemeralPoint;
	}

	/// <summary>
	/// Compute the shared key of <c>klenBits</c> bits from the peer's ephemeral
	/// value <c>peerR</c>. Must be called after <see cref="Sm9KeyExchange.GenerateEphemeral"/>.
	/// </summary>
	/// <remarks>
	/// <para>
	/// <c>peerR</c> must be a point of SM9's own G1 - the curve is checked, not just the
	/// curve equation the point carries with it.
	/// </para><para>
	/// The ephemeral answers exactly one peer value. GM/T 0044.3-2016 6.1 A2 and B2
	/// draw a fresh r for each exchange, and one r combined with two peer values
	/// yields two shared keys the same party legitimately agrees on, so this call
	/// discards the ephemeral once it has derived a key: another exchange has to
	/// begin with a further <see cref="Sm9KeyExchange.GenerateEphemeral"/>. The confirmation tags of the
	/// exchange just completed remain available.</para>
	/// </remarks>
	public virtual byte[] CalculateKey(int klenBits, ECPoint peerR) {
		if (klenBits <= 0) {
			// match SM9KEMGenerator: a non-positive length has no KDF output
			throw new System.ArgumentException("klenBits must be positive");
		}
		if ((klenBits % 8) != 0) {
			// the key comes back as bytes and the KDF answers only a whole number of them; checked
			// here, before the ephemeral is combined with the peer value and discarded, rather than
			// letting the KDF refuse it afterwards
			throw new System.ArgumentException("klenBits must be a whole number of bytes");
		}
		if (ephemeralPoint == null) {
			throw new System.InvalidOperationException("generateEphemeral must be called first");
		}
		// isValid() alone answers against the point's own curve, so a point of an unrelated
		// curve - a NIST P-256 generator, say - passed it and went on to produce a "shared
		// key". The curve is checked first; with G1's cofactor 1, on-curve and not infinite
		// then settles membership of G1. The JCA path decodes 64 raw bytes onto G1 itself and
		// never had the gap.
		peerR = peerR.Normalize();
		if (peerR.IsInfinity || !Sm9Curve.G1.Equals(peerR.Curve) || !peerR.IsValid) {
			throw new System.ArgumentException("invalid SM9 peer ephemeral point");
		}
		BigInteger r = ephemeralScalar;
		Fp12 gPP = key.MasterPublicKey.PairingWithP2();
		// e(P_pub-e, P2)
		Sm9g2Point de = key.PrivatePoint;
		// e(P_pub-e, P2) is public and kept with the master public key, so r raises it through the
		// comb over the table it keeps; the pairing with the peer's point is this exchange's own,
		// and r raises it through powSecure
		Fp12 v1;
		Fp12 v2;
		Fp12 v3;
		// g1, g2, g3
		if (initiator) {
			v1 = gPP.PowSecureFixedBase(r);
			// e(P_pub-e,P2)^rA
			v2 = Sm9Pairing.Pairing(peerR, de);
			// e(RB, deA)
			v3 = v2.PowSecure(r);
		}
		else {
			v1 = Sm9Pairing.Pairing(peerR, de);
			// e(RA, deB)
			v2 = gPP.PowSecureFixedBase(r);
			// e(P_pub-e,P2)^rB
			v3 = v1.PowSecure(r);
		}
		byte[] ownIdentity = key.Identity;
		byte[] ra = Sm9Curve.G1ToBytes(initiator ? ephemeralPoint : peerR);
		byte[] rb = Sm9Curve.G1ToBytes(initiator ? peerR : ephemeralPoint);
		// what the confirmation tags read is set only once all of it is formed, as they take g1
		// being set for the whole: a call failing between one assignment and the next - a draw from
		// the default source failing in the pairing, say - had left tags that threw
		// NullPointerException, where they refuse an exchange that has not completed
		g1 = v1;
		g2 = v2;
		g3 = v3;
		identityA = initiator ? ownIdentity : peerIdentity;
		identityB = initiator ? peerIdentity : ownIdentity;
		raBytes = ra;
		rbBytes = rb;
		// r has now been combined with a peer value: drop it, so a further exchange on this object
		// has to draw a fresh one rather than answer a second peer value with the same ephemeral.
		// The tags read raBytes / rbBytes, taken above, so they are unaffected.
		ephemeralScalar = null;
		ephemeralPoint = null;
		// Z = ID_A || ID_B || R_A || R_B || g1 || g2 || g3, built in arrays this method can erase:
		// g1, g2 and g3 are the secret the shared key is derived from, and a ByteArrayOutputStream
		// would have kept them in a backing array nothing clears. Z is assembled in a single call
		// for the same reason: joining g1b, g2b and g3b first would leave an intermediate copy of
		// them that nothing erases.
		byte[] g1b = Sm9Pairing.ToBytes(g1);
		byte[] g2b = Sm9Pairing.ToBytes(g2);
		byte[] g3b = Sm9Pairing.ToBytes(g3);
		byte[] z = Arrays.Concatenate(new byte[][] { identityA, identityB, raBytes, rbBytes, g1b, g2b, g3b });
		// GM/T 0044.3-2016 6.1 B5 and A7 derive SK with no all-zero check, unlike the KDF sites of
		// 0044.4 (6.1.1 A6 and 7.1.1 A6 redraw r, 6.2.1 B3 and 7.2.1 B3 report an error). The
		// difference is the standard's and is kept here: do not add the check to match the 0044.4
		// sites. Both parties derive SK from the same input, so a check 0044.3 does not ask for
		// would fail an exchange that a peer following the standard completes.
		try {
			return Sm9Sm3.Kdf(z, klenBits);
		}
		finally {
			Arrays.Clear(z);
			Arrays.Clear(g1b);
			Arrays.Clear(g2b);
			Arrays.Clear(g3b);
		}
	}

	/// <summary>
	/// S_B = Hash(0x82 || g1 || Hash(g2||g3||IDA||IDB||RA||RB)): the confirmation
	/// the responder sends to (and the initiator checks against) the initiator.
	/// </summary>
	/// <remarks>
	/// The returned tag is a secret authenticator; a received value must be compared
	/// against it with <see cref="Arrays.ConstantTimeAreEqual"/>,
	/// not <c>Arrays.equals</c>, to avoid a timing side channel.
	/// </remarks>
	public virtual byte[] ResponderConfirmation {
		get {
			return Confirmation(unchecked((byte)(0x82)));
		}
	}

	/// <summary>
	/// S_A = Hash(0x83 || g1 || Hash(g2||g3||IDA||IDB||RA||RB)): the confirmation
	/// the initiator sends to (and the responder checks against) the responder.
	/// </summary>
	/// <remarks>
	/// The returned tag is a secret authenticator; a received value must be compared
	/// against it with <see cref="Arrays.ConstantTimeAreEqual"/>,
	/// not <c>Arrays.equals</c>, to avoid a timing side channel.
	/// </remarks>
	public virtual byte[] InitiatorConfirmation {
		get {
			return Confirmation(unchecked((byte)(0x83)));
		}
	}

	private byte[] Confirmation(byte tag) {
		if (g1 == null) {
			throw new System.InvalidOperationException("calculateKey must be called first");
		}
		SM3Digest sm3 = new SM3Digest();
		Update(sm3, g2);
		Update(sm3, g3);
		Update(sm3, identityA);
		Update(sm3, identityB);
		Update(sm3, raBytes);
		Update(sm3, rbBytes);
		byte[] inner = new byte[32];
		sm3.DoFinal(inner, 0);
		sm3.Update(tag);
		Update(sm3, g1);
		Update(sm3, inner);
		// inner is a hash over g2 and g3, two of the values the shared key is derived from: erased
		// once the digest has taken it, as their serialised copies are
		Arrays.Clear(inner);
		byte[] @out = new byte[32];
		sm3.DoFinal(@out, 0);
		return @out;
	}

	private static void Update(SM3Digest sm3, byte[] b) {
		sm3.BlockUpdate(b, 0, b.Length);
	}

	/// <summary>
	/// Feed a pairing value to the digest. g1, g2 and g3 are the secret the shared key is derived
	/// from, so the array it is serialised into is erased once the digest has taken it, as
	/// calculateKey erases its copies.
	/// </summary>
	private static void Update(SM3Digest sm3, Fp12 g) {
		byte[] b = Sm9Pairing.ToBytes(g);
		Update(sm3, b);
		Arrays.Clear(b);
	}
}
