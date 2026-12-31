namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using CryptoException = Org.BouncyCastle.Crypto.CryptoException;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using Fp12 = Org.BouncyCastle.Math.EC.Sm9.Fp12;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IECConstants = Org.BouncyCastle.Math.EC.IECConstants;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithID = Org.BouncyCastle.Crypto.Parameters.ParametersWithID;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9SigMasterPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9SigMasterPrivateKeyParameters;
using Sm9SigMasterPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9SigMasterPublicKeyParameters;
using Sm9SigPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Sm9SigPrivateKeyParameters;
using Sm9Sm3 = Org.BouncyCastle.Crypto.Generators.Sm9Sm3;
using Sm9g2Point = Org.BouncyCastle.Math.EC.Sm9.Sm9g2Point;

/// <summary>The SM9 identity-based digital signature algorithm (GM/T 0044.2-2016).</summary>
/// <remarks>
/// <para>
/// For signing, initialise with an <see cref="Sm9SigPrivateKeyParameters"/> (optionally
/// wrapped in <see cref="ParametersWithRandom"/>). For verifying, initialise with an
/// <see cref="Sm9SigMasterPublicKeyParameters"/> wrapped in a <see cref="ParametersWithID"/>
/// carrying the signer's identity.
/// </para><para>
/// The produced signature is encoded as h (32 bytes, big-endian) followed by the
/// uncompressed encoding of the G1 point S (0x04 || x || y), and that is the only
/// encoding verification accepts.
/// </para><para>
/// The message comes first in H2's input M || w, so it is hashed as update() is given it rather than
/// held until the signature is made or checked: each draw of the nonce, and verification, takes the
/// hash up from the state the message leaves.</para>
/// </remarks>
public partial class Sm9Signer : ISigner {
	/// <summary>
	/// Draws of the nonce r allowed for one signature. A draw is discarded when it falls outside
	/// [1, N-1], which a draw of N's bit length does with probability under 0.29, or when the scalar
	/// l comes out zero, the standard's own retry, with probability about 2^-255. Needing this many
	/// draws in a row has a probability below 2^-220, so reaching it means the random source is not
	/// producing usable values rather than that the draws were unlucky.
	/// </summary>
	private const int MAX_REDRAWS = 128;

	/// <summary>
	/// The bytes of H2's output that are kept: hlen = 8 * ceil(5 * log2(N) / 32) bits (GM/T 0044.2
	/// 5.4.2.3), which SM9Sm3.h2 works out for any N, is 320 bits for this one - all of the first
	/// output of SM3 and the leftmost 8 bytes of the second.
	/// </summary>
	private const int HLEN = 40;

	/// <summary>A block of zeros, whose words and their expansion are all zero.</summary>
	private static readonly byte[] ZEROS = new byte[64];

	// H2's input as far as it is known, from init on: its prefix 0x02 and the message given since
	private readonly SM3Digest digest = new SM3Digest();

	private bool forSigning;

	private Sm9SigPrivateKeyParameters signKey;

	private Sm9SigMasterPublicKeyParameters verifyKey;

	private byte[] identity;

	private SecureRandom random;

	private Fp12 g;

	// e(P1, P_pub-s), signing's base
	public virtual void Init(bool forSigning, ICipherParameters param) {
		// what the previous init installed is dropped before the new parameters are examined, so
		// that an init this goes on to refuse leaves the signer uninitialised - generateSignature
		// and verifySignature then say so - rather than still holding the last key for them to
		// use; the message pending from before goes with it, as it does on an init that succeeds
		this.forSigning = false;
		this.signKey = null;
		this.verifyKey = null;
		this.identity = null;
		this.random = null;
		this.g = null;
		Restart();
		// ParametersWithID goes outside ParametersWithRandom - the order the crypto.params package
		// documentation gives, and the one SM2Signer takes - and the random source is unwrapped only
		// for signing. A chain nested the other way round, or carrying the same wrapper twice,
		// leaves a wrapper where the key should be and is refused below as a key of the wrong kind.
		ICipherParameters @base = param;
		byte[] id = null;
		if (@base is ParametersWithID) {
			// a copy rather than the caller's array: verifySignature reads the identity only
			// when it runs, so a caller that reused its array after init had its signatures
			// checked against whichever identity the array held by then
			id = Arrays.Clone(((ParametersWithID)@base).ID);
			@base = ((ParametersWithID)@base).Parameters;
		}
		Sm9SigPrivateKeyParameters key = null;
		Sm9SigMasterPublicKeyParameters master;
		SecureRandom random = null;
		if (forSigning) {
			if (@base is ParametersWithRandom) {
				random = ((ParametersWithRandom)@base).Random;
				@base = ((ParametersWithRandom)@base).Parameters;
			}
			if (!(@base is Sm9SigPrivateKeyParameters)) {
				// named, as SM9Engine names the key it needs, rather than left to the cast below
				// to fail with a ClassCastException
				throw new System.ArgumentException("SM9 signing requires an SM9SigPrivateKeyParameters user key");
			}
			key = (Sm9SigPrivateKeyParameters)@base;
			master = key.GetMasterPublicKey();
		}
		else {
			if (!(@base is Sm9SigMasterPublicKeyParameters)) {
				throw new System.ArgumentException("SM9 verification requires an SM9SigMasterPublicKeyParameters master public key");
			}
			if (id == null) {
				throw new System.ArgumentException("SM9 verification requires the signer identity (ParametersWithID)");
			}
			if (id.Length == 0) {
				// refused as the encryption side refuses it, and as the KGC does: no signing key
				// is derived for an empty identity, so no signature verifies under one
				throw new System.ArgumentException("identity cannot be empty");
			}
			master = (Sm9SigMasterPublicKeyParameters)@base;
		}
		// g = e(P1, P_pub-s) is signing's base; verification takes its pairings as one product
		Fp12 pairing = forSigning ? master.PairingWithP1() : null;
		this.signKey = key;
		this.verifyKey = master;
		this.identity = id;
		this.random = forSigning ? CryptoServicesRegistrar.GetSecureRandom(random) : null;
		this.g = pairing;
		this.forSigning = forSigning;
	}

	public virtual void Update(byte b) {
		digest.Update(b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		// a range outside the array is refused rather than left to SM3Digest, which takes a negative
		// length for none and would sign a message short of what was passed
		if (off < 0 || len < 0 || off > @in.Length - len) {
			throw new System.IndexOutOfRangeException();
		}
		digest.BlockUpdate(@in, off, len);
	}

	public virtual byte[] GenerateSignature() {
		if (!forSigning) {
			throw new System.InvalidOperationException("SM9Signer not initialised for signing");
		}
		try {
			return Sign();
		}
		finally {
			// the message is consumed however signing ends
			Restart();
		}
	}

	private byte[] Sign() {
		// taken before any nonce is drawn: a key destroyed since init is reported through the
		// CryptoException generateSignature declares, not as the key's IllegalStateException
		ECPoint ds;
		try {
			ds = signKey.GetPrivatePoint();
		}
		catch (System.InvalidOperationException e) {
			throw new CryptoException("SM9 signing key destroyed", e);
		}
		BigInteger n = Sm9Curve.N;
		BigInteger h;
		BigInteger l;
		for (int attempt = 0; ; ++attempt) {
			if (attempt == MAX_REDRAWS) {
				// GM/T 0044.2 6.1 A5 redraws r when l comes out zero and does not bound the
				// redraws, because each is independent with probability about 2^-255. A source that
				// yields nothing usable - only zeros, say - would make the loop spin rather than
				// fail, so it is bounded: reaching this many draws is not a chance event.
				throw new CryptoException("SM9 signing could not draw a usable nonce");
			}
			// A2: r in [1, N-1], drawn and range-checked here, where RandomDSAKCalculator redraws
			// an out-of-range value without limit and so never returned for such a source
			BigInteger r = BigIntegers.CreateRandomBigInteger(n.BitLength(), random);
			if (r.Signum() == 0 || r.CompareTo(n) >= 0) {
				continue;
			}
			Fp12 w = g.PowSecureFixedBase(r);
			// A3: w = g^r (r is the secret nonce)
			byte[] wb = Sm9Pairing.ToBytes(w);
			try {
				h = H2(wb);
				// A4: h = H2(M || w, N)
			}
			finally {
				Arrays.Clear(wb);
			}
			// A5: l = (r - h) mod N, formed with the constant-time helper because r is the secret
			// nonce. r.subtract(h).mod(n) costs the reduction more work when the difference
			// underflows, which is the predicate r < h - and h travels in the signature, so that
			// is a public threshold on the secret r. h2 returns a value in [1, N-1] and the draw
			// above an r in [1, N-1], so both are inside the [0, N) the helper requires. The KGC's
			// own key derivation already uses these helpers on the master secret for the same
			// reason.
			l = BigIntegers.ModSubtract(n, r, h);
			if (l.Signum() != 0) {
				break;
			}
		}
		ECPoint s = Sm9Curve.MultiplySecure(ds, l).Normalize();
		// A6: S = [l]ds
		return EncodeSignature(h, s);
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || verifyKey == null) {
			// forSigning is false until an init says otherwise, so a signer never initialised
			// reached the key it does not have and failed with a NullPointerException
			throw new System.InvalidOperationException("SM9Signer not initialised for verification");
		}
		try {
			return Verify(signature);
		}
		finally {
			// the message is consumed however verification ends
			Restart();
		}
	}

	private bool Verify(byte[] signature) {
		// h || 0x04 || x || y, exactly as generateSignature() writes it: decodePoint() would also
		// take S in the hybrid form (0x06 / 0x07 || x || y), a second encoding of every signature
		if (signature.Length != 97 || signature[32] != 0x04) {
			return false;
		}
		BigInteger n = Sm9Curve.N;
		BigInteger h = new BigInteger(1, Arrays.CopyOfRange(signature, 0, 32));
		// B1
		if (h.CompareTo(IECConstants.One) < 0 || h.CompareTo(n.Subtract(IECConstants.One)) > 0) {
			return false;
		}
		// The catch covers the decode and nothing else. It used to span the whole body, the
		// pairing and the tower arithmetic included, so an internal arithmetic defect anywhere
		// in that chain would have presented as "this signature is invalid" rather than
		// surfacing - the shape this project's own conventions warn against. Past the decode
		// every value has been checked, and the two ways the algebra can still be undefined are
		// answered explicitly below.
		ECPoint s;
		try {
			s = Sm9Curve.G1.DecodePoint(Arrays.CopyOfRange(signature, 32, signature.Length));
			// B2
		}
		catch (System.ArgumentException e) {
			// a coordinate at or above q is not a field element: an invalid signature, not an error
			return false;
		}
		if (s.IsInfinity || !s.IsValid) {
			return false;
		}
		BigInteger h1 = Sm9Sm3.H1(Arrays.Append(identity, Sm9SigMasterPrivateKeyParameters.HID), n);
		// B5
		// B4, B6 - B8: w' = u * t, with u = e(S, P), P = [h1]P2 + P_pub-s, and t = g^h for
		// g = e(P1, P_pub-s). By bilinearity that is e([h1]S, P2) e(S + [h]P1, P_pub-s), two
		// pairings of public points, which one Miller loop and one final exponentiation give in
		// place of a multiplication in G2, an exponentiation in G_T and a pairing. S + [h]P1 may be
		// the point at infinity, whose pairing is 1. So may P, for the identity the KGC can issue no
		// key for, H1(identity || hid, N) = -ks mod N: w' is then t alone, and verifies only an h
		// with H2(M || g^h, N) = h. [h]P1 goes through the fixed-point comb, over the table P1
		// keeps once it is built, where ECPoint.multiply doubles once for each bit of h, and [h1]S,
		// both of whose factors are public, through the GLV method, which doubles once for each
		// bit of a half of h1 about 128 bits long.
		ECPoint a = Sm9Curve.MultiplyPublic(s, h1);
		ECPoint b = s.Add((new FixedPointCombMultiplier()).Multiply(Sm9Curve.P1, h));
		Fp12 w = Sm9Pairing.MultiPair(new ECPoint[] { a, b }, new Sm9g2Point[] { Sm9Curve.P2, verifyKey.PointG2 });
		byte[] wb = Sm9Pairing.ToBytes(w);
		try {
			return H2(wb).Equals(h);
			// B9
		}
		finally {
			Arrays.Clear(wb);
		}
	}

	public virtual void Reset() {
		Restart();
	}

	/// <summary>
	/// Start H2's input over, from its prefix 0x02, keeping nothing of the message before.
	/// SM3Digest keeps the words of the block it is filling and of the last it compressed, and that
	/// block's expansion, where its reset() does not reach; a block of zeros compressed first
	/// overwrites them all with zeros.
	/// </summary>
	private void Restart() {
		digest.Reset();
		digest.BlockUpdate(ZEROS, 0, ZEROS.Length);
		digest.Reset();
		digest.Update(unchecked((byte)(0x02)));
	}

	/// <summary>
	/// H2(M || w, N) (GM/T 0044.2 5.4.2.3), for the message M the digest has been given: the leftmost
	/// HLEN bytes of SM3(0x02 || M || w || 1) || SM3(0x02 || M || w || 2), the counter 32 bits
	/// big-endian, reduced into [1, N-1], as SM9Sm3.h2 computes it from the whole input. The digest
	/// is copied rather than finished, so that a nonce drawn again takes the hash up from the state
	/// the message left, and each counter starts from a copy of the state w leaves, as the counters
	/// of SM9Sm3 do.
	/// </summary>
	private BigInteger H2(byte[] w) {
		SM3Digest sm3 = new SM3Digest(digest);
		sm3.BlockUpdate(w, 0, w.Length);
		SM3Digest afterW = new SM3Digest(sm3);
		byte[] ha = new byte[HLEN];
		int ct = 1;
		for (int off = 0; off < HLEN; off += 32) {
			sm3.Reset(afterW);
			sm3.Update((byte)(ct >>> 24));
			sm3.Update((byte)(ct >>> 16));
			sm3.Update((byte)(ct >>> 8));
			sm3.Update((byte)ct);
			if (HLEN - off >= 32) {
				sm3.DoFinal(ha, off);
			}
			else {
				// doFinal always writes 32 bytes: the output wanted in part goes through a block of
				// its own, erased once the wanted bytes are copied out, as SM9Sm3 erases it
				byte[] last = new byte[32];
				sm3.DoFinal(last, 0);
				JavaSystem.Arraycopy(last, 0, ha, off, HLEN - off);
				Arrays.Clear(last);
			}
			++ct;
		}
		// the copy holds the last words of w, which reset() would leave, and is overwritten from a
		// fresh digest, as SM9Sm3 overwrites its copy
		afterW.Reset(new SM3Digest());
		// Ha, exactly hlen bits long, interpreted big-endian
		return (new BigInteger(1, ha)).Mod(Sm9Curve.N.Subtract(IECConstants.One)).Add(IECConstants.One);
	}

	private static byte[] EncodeSignature(BigInteger h, ECPoint s) {
		return Arrays.Concatenate(BigIntegers.AsUnsignedByteArray(32, h), s.GetEncoded(false));
	}
}
