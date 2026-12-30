namespace Org.BouncyCastle.Crypto.Signers;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using CustomNamedCurves = Org.BouncyCastle.Crypto.EC.CustomNamedCurves;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using ECKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECKeyParameters;
using ECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.ECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using ISigner = Org.BouncyCastle.Crypto.ISigner;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Strings = Org.BouncyCastle.Utilities.Strings;
using X9ECParameters = Org.BouncyCastle.Asn1.X9.X9ECParameters;

/*
 * Schnorr signatures for secp256k1 per
 * <a href="https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki">BIP-340</a> (with the
 * BIP-340bis variable-length-message extension).
 * <p>
 * Public keys are the 32-byte big-endian X coordinate of the unique even-Y curve point with that X.
 * Signatures are the fixed 64-byte concatenation {@code bytes(R) || bytes(s)} — neither encoding
 * matches BC's ECDSA defaults.
 * <p>
 * Auxiliary randomness follows the usual BC low-level signer convention: the signer is randomized by
 * default. A {@link ParametersWithRandom} on {@link #init} supplies the source for the fresh 32-byte
 * {@code aux_rand} drawn per {@link #generateSignature} call (BIP-340 §3.2, recommended for side-channel
 * hardening); when none is supplied the default {@link CryptoServicesRegistrar} source is substituted, as
 * for {@link SM2Signer} / {@link ECDSASigner}. Deterministic Schnorr (aux_rand = 0^32) is BIP-340 compliant
 * but must be requested explicitly via {@link #BIP340Signer(boolean)} — the absence of a supplied
 * SecureRandom does not silently select it.
 */
public partial class Bip340Signer : ISigner {
	private const int X_SIZE = 32;

	private const int AUX_RAND_SIZE = 32;

	private const int SIGNATURE_SIZE = 64;

	private static readonly ECDomainParameters SECP256K1;

	private static readonly BigInteger P;

	// Pre-hashed tag bytes per BIP-340 sec. 3.2: T = SHA256(tag), H_tag(x) = SHA256(T || T || x).
	private static readonly byte[] TAG_HASH_AUX;

	private static readonly byte[] TAG_HASH_NONCE;

	private static readonly byte[] TAG_HASH_CHALLENGE;

	private readonly Bip340Signer.Buffer buffer = new Bip340Signer.Buffer();

	private readonly bool deterministic;

	private bool forSigning;

	private ECPrivateKeyParameters privateKey;

	private ECPublicKeyParameters publicKey;

	private SecureRandom auxRandSource;

	private ECPoint signingP;

	/*
	 * Create a randomized BIP-340 signer: a per-signature {@code aux_rand} is drawn from the supplied
	 * {@link ParametersWithRandom} source, or the default {@link CryptoServicesRegistrar} source when none
	 * is supplied.
	 */
	public Bip340Signer() : this(false) {
	}

	/*
	 * @param deterministic when {@code true}, sign deterministically with {@code aux_rand = 0^32} (BIP-340
	 *                      §3.3 default signing with empty auxiliary randomness) and ignore any supplied
	 *                      SecureRandom; when {@code false} (the usual case) draw a per-signature 32-byte
	 *                      {@code aux_rand} from the supplied or default SecureRandom.
	 */
	public Bip340Signer(bool deterministic) {
		this.deterministic = deterministic;
	}

	/*
	 * secp256k1 domain parameters. Use to construct {@link ECPrivateKeyParameters} / call an
	 * {@link org.bouncycastle.crypto.generators.ECKeyPairGenerator} for BIP-340.
	 */
	public static ECDomainParameters GetDomain() {
		return SECP256K1;
	}

	/*
	 * Lift a 32-byte x-only BIP-340 public key to an {@link ECPublicKeyParameters} carrying the unique
	 * even-Y secp256k1 point with that X. Returns {@code null} for the cases BIP-340 §3.1 defines as
	 * verification failures: wrong length, X out of {@code [0, p)}, or no curve point with that X.
	 */
	public static ECPublicKeyParameters DecodePublicKey(byte[] xOnly) {
		if (xOnly != null && xOnly.Length == X_SIZE) {
			try {
				ECPoint q = SECP256K1.Curve.DecodePoint(Arrays.Prepend(xOnly, unchecked((byte)(0x02))));
				return new ECPublicKeyParameters(q, SECP256K1);
			}
			catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			}
		}
		return null;
	}

	public virtual void Init(bool forSigning, ICipherParameters parameters) {
		SecureRandom providedRandom = null;
		if (parameters is ParametersWithRandom) {
			ParametersWithRandom withRandom = (ParametersWithRandom)parameters;
			parameters = withRandom.Parameters;
			providedRandom = withRandom.Random;
		}
		if (forSigning) {
			InitSign((ECPrivateKeyParameters)parameters, null, providedRandom);
		}
		else {
			InitVerify((ECPublicKeyParameters)parameters);
		}
	}

	/*
	 * Initialise with a key pair whose public key is already to hand, drawing {@code aux_rand} from the
	 * default {@link CryptoServicesRegistrar} source when signing.
	 *
	 * @param keyPair a secp256k1 key pair, as produced by
	 *                {@link org.bouncycastle.crypto.generators.ECKeyPairGenerator} over {@link #getDomain()}.
	 * @see #init(boolean, AsymmetricCipherKeyPair, SecureRandom)
	 */
	public virtual void Init(bool forSigning, AsymmetricCipherKeyPair keyPair) {
		Init(forSigning, keyPair, null);
	}

	/*
	 * Initialise with a key pair whose public key is already to hand.
	 * <p>
	 * Signing needs the public point twice - for the parity of {@code d} and for {@code bytes(P)} in the
	 * nonce and challenge hashes (BIP-340 sec. 3.3 steps 3-4) - and otherwise derives it with a
	 * {@code d'*G} multiplication, which is about half the cost of producing a signature. A caller that
	 * already holds the public key can supply it here and skip that.
	 * <p>
	 * <b>The public key must be the one belonging to the private key.</b> That is not checked, since
	 * checking it means performing the very multiplication being avoided; supplying any other key simply
	 * yields a signature that does not verify. Prefer a pair that came from
	 * {@link org.bouncycastle.crypto.generators.ECKeyPairGenerator}, or one whose public half was read
	 * back through {@link #decodePublicKey} from storage that recorded it alongside the private key.
	 *
	 * @param keyPair a secp256k1 key pair; only the public half is used when {@code forSigning} is false.
	 * @param random  source for the per-signature {@code aux_rand}, or null for the default
	 *                {@link CryptoServicesRegistrar} source. Ignored when verifying, and by a signer
	 *                constructed with {@link #BIP340Signer(boolean) deterministic} signing.
	 */
	public virtual void Init(bool forSigning, AsymmetricCipherKeyPair keyPair, SecureRandom random) {
		if (forSigning) {
			ECPublicKeyParameters ecPublicKey = (ECPublicKeyParameters)keyPair.Public;
			CheckSecp256k1(ecPublicKey.Parameters);
			InitSign((ECPrivateKeyParameters)keyPair.Private, ecPublicKey.Q, random);
		}
		else {
			InitVerify((ECPublicKeyParameters)keyPair.Public);
		}
	}

	private void InitSign(ECPrivateKeyParameters ecPrivateKey, ECPoint knownP, SecureRandom providedRandom) {
		CheckSecp256k1(ecPrivateKey.Parameters);
		this.forSigning = true;
		this.privateKey = ecPrivateKey;
		this.publicKey = null;
		this.auxRandSource = deterministic ? null : CryptoServicesRegistrar.GetSecureRandom(providedRandom);
		// derived once here rather than per generateSignature() call, which recomputed it every time.
		this.signingP = (knownP != null) ? knownP : (new FixedPointCombMultiplier()).Multiply(SECP256K1.G, ecPrivateKey.D).Normalize();
		InitFinished();
	}

	private void InitVerify(ECPublicKeyParameters ecPublicKey) {
		CheckSecp256k1(ecPublicKey.Parameters);
		this.forSigning = false;
		this.privateKey = null;
		this.publicKey = ecPublicKey;
		this.auxRandSource = null;
		this.signingP = null;
		InitFinished();
	}

	private void InitFinished() {
		CryptoServicesRegistrar.CheckConstraints(Utils.GetDefaultProperties("BIP340", forSigning ? (ECKeyParameters)privateKey : publicKey, forSigning));
		Reset();
	}

	public virtual void Update(byte b) {
		buffer.Write((sbyte)b);
	}

	public virtual void BlockUpdate(byte[] @in, int off, int len) {
		buffer.Write(@in, off, len);
	}

	public virtual byte[] GenerateSignature() {
		if (!forSigning || null == privateKey) {
			throw new System.InvalidOperationException("BIP340Signer not initialised for signature generation");
		}
		byte[] auxRand = new byte[AUX_RAND_SIZE];
		if (auxRandSource != null) {
			auxRandSource.NextBytes(auxRand);
		}
		return buffer.GenerateSignature(privateKey, auxRand, signingP);
	}

	public virtual bool VerifySignature(byte[] signature) {
		if (forSigning || null == publicKey) {
			throw new System.InvalidOperationException("BIP340Signer not initialised for verification");
		}
		return buffer.VerifySignature(publicKey, signature);
	}

	public virtual void Reset() {
		buffer.Reset();
	}

	// BIP-340 sec. 3.3 Default Signing.
	private static byte[] Sign(ECPrivateKeyParameters privateKey, byte[] m, byte[] auxRand, ECPoint P_pt) {
		BigInteger n = SECP256K1.N;
		// Steps 1-2: d' = int(sk); fail if d' = 0 or d' >= n.
		BigInteger d = privateKey.D;
		if (d.Signum() <= 0 || d.CompareTo(n) >= 0) {
			throw new System.ArgumentException("BIP-340 private key out of range");
		}
		ECMultiplier mult = new FixedPointCombMultiplier();
		// Steps 3-4: P = d' * G (supplied by init); d = d' if has_even_y(P) else n - d'.
		if (!HasEvenY(P_pt)) {
			d = n.Subtract(d);
		}
		byte[] pBytes = XBytes(P_pt);
		// Steps 5-8: t = bytes(d) XOR H_aux(a); k' = int(H_nonce(t || bytes(P) || m)) mod n; fail if k' = 0.
		byte[] t = BigIntegers.AsUnsignedByteArray(X_SIZE, d);
		Bytes.XorTo(X_SIZE, TaggedHash(TAG_HASH_AUX, auxRand), t);
		Sha256Digest h = TaggedDigest(TAG_HASH_NONCE);
		h.BlockUpdate(t, 0, X_SIZE);
		h.BlockUpdate(pBytes, 0, X_SIZE);
		h.BlockUpdate(m, 0, m.Length);
		byte[] rand = new byte[X_SIZE];
		h.DoFinal(rand, 0);
		BigInteger k = BigIntegers.FromUnsignedByteArray(rand).Mod(n);
		if (k.Signum() == 0) {
			throw new System.InvalidOperationException("BIP-340 nonce derivation produced zero");
		}
		// Steps 9-10: R = k' * G; k = k' if has_even_y(R) else n - k'.
		ECPoint R_pt = mult.Multiply(SECP256K1.G, k).Normalize();
		if (!HasEvenY(R_pt)) {
			k = n.Subtract(k);
		}
		byte[] rBytes = XBytes(R_pt);
		// Steps 11-12: e = int(H_challenge(bytes(R) || bytes(P) || m)) mod n; sig = bytes(R) || bytes((k + e*d) mod n).
		BigInteger e = ChallengeScalar(rBytes, pBytes, m);
		// the secret d and nonce k are kept off BigInteger.mod, whose cost follows the quotient; both are in [1, n-1] after the conditional negations above, e is reduced by challengeScalar, and n is odd
		BigInteger s = BigIntegers.ModAdd(n, k, BigIntegers.ModMult(n, e, d));
		byte[] sig = new byte[SIGNATURE_SIZE];
		JavaSystem.Arraycopy(rBytes, 0, sig, 0, X_SIZE);
		BigIntegers.AsUnsignedByteArray(s, sig, X_SIZE, X_SIZE);
		return sig;
	}

	// BIP-340 sec. 3.4 Verification.
	private static bool Verify(ECPublicKeyParameters publicKey, byte[] m, byte[] sig) {
		if (sig == null || sig.Length != SIGNATURE_SIZE) {
			return false;
		}
		BigInteger n = SECP256K1.N;
		// Steps 2-3: r = int(sig[0:32]); s = int(sig[32:64]); fail if r >= p or s >= n.
		BigInteger r = BigIntegers.FromUnsignedByteArray(sig, 0, X_SIZE);
		BigInteger s = BigIntegers.FromUnsignedByteArray(sig, X_SIZE, X_SIZE);
		if (r.CompareTo(P) >= 0 || s.CompareTo(n) >= 0) {
			return false;
		}
		// Step 1: P = lift_x(int(pk)). The key arrived through a validating decode, so just normalise parity.
		ECPoint P_lift = publicKey.Q;
		// Guaranteed normalized and validated already
		if (!HasEvenY(P_lift)) {
			P_lift = P_lift.Negate();
		}
		byte[] pBytes = XBytes(P_lift);
		byte[] rBytes = BigIntegers.AsUnsignedByteArray(X_SIZE, r);
		// Steps 4-5: e = int(H_challenge(bytes(r) || bytes(P) || m)) mod n; R = s*G - e*P.
		BigInteger e = ChallengeScalar(rBytes, pBytes, m);
		ECPoint R_pt = ECAlgorithms.SumOfTwoMultiplies(SECP256K1.G, s, P_lift, n.Subtract(e)).Normalize();
		// Steps 6-8: accept iff R is finite, has_even_y(R), x(R) = r.
		if (R_pt.IsInfinity || !HasEvenY(R_pt)) {
			return false;
		}
		return R_pt.AffineXCoord.ToBigInteger().Equals(r);
	}

	private static BigInteger ChallengeScalar(byte[] rBytes, byte[] pBytes, byte[] m) {
		Sha256Digest h = TaggedDigest(TAG_HASH_CHALLENGE);
		h.BlockUpdate(rBytes, 0, X_SIZE);
		h.BlockUpdate(pBytes, 0, X_SIZE);
		h.BlockUpdate(m, 0, m.Length);
		byte[] @out = new byte[X_SIZE];
		h.DoFinal(@out, 0);
		return BigIntegers.FromUnsignedByteArray(@out).Mod(SECP256K1.N);
	}

	private static bool HasEvenY(ECPoint point) {
		return !point.AffineYCoord.TestBitZero();
	}

	private static byte[] XBytes(ECPoint point) {
		return point.AffineXCoord.GetEncoded();
	}

	private static Sha256Digest TaggedDigest(byte[] tagHash) {
		Sha256Digest h = new Sha256Digest();
		h.BlockUpdate(tagHash, 0, X_SIZE);
		h.BlockUpdate(tagHash, 0, X_SIZE);
		return h;
	}

	private static byte[] TaggedHash(byte[] tagHash, byte[] data) {
		Sha256Digest h = TaggedDigest(tagHash);
		h.BlockUpdate(data, 0, data.Length);
		byte[] @out = new byte[X_SIZE];
		h.DoFinal(@out, 0);
		return @out;
	}

	private static byte[] TagHash(string tag) {
		byte[] tagBytes = Strings.ToUtf8ByteArray(tag);
		Sha256Digest h = new Sha256Digest();
		h.BlockUpdate(tagBytes, 0, tagBytes.Length);
		byte[] @out = new byte[X_SIZE];
		h.DoFinal(@out, 0);
		return @out;
	}

	private static void CheckSecp256k1(ECDomainParameters @params) {
		if (!SECP256K1.N.Equals(@params.N)) {
			throw new System.ArgumentException("BIP-340 requires secp256k1");
		}
	}

	internal sealed partial class Buffer : ByteArrayOutputStream {
		internal byte[] GenerateSignature(ECPrivateKeyParameters privateKey, byte[] auxRand, ECPoint signingP) {
			lock (this) {
				try {
					return Bip340Signer.Sign(privateKey, Arrays.CopyOf(buf, count), auxRand, signingP);
				}
				finally {
					Reset();
				}
			}
		}

		internal bool VerifySignature(ECPublicKeyParameters publicKey, byte[] signature) {
			lock (this) {
				try {
					return Bip340Signer.Verify(publicKey, Arrays.CopyOf(buf, count), signature);
				}
				finally {
					Reset();
				}
			}
		}

		public override void Reset() {
			lock (this) {
				Arrays.Fill(buf, 0, count, unchecked((byte)(0)));
				this.count = 0;
			}
		}
	}

	static Bip340Signer() {
		{
			X9ECParameters x9 = CustomNamedCurves.GetByName("secp256k1");
			SECP256K1 = new ECDomainParameters(x9);
			P = SECP256K1.Curve.Field.Characteristic;
			TAG_HASH_AUX = TagHash("BIP0340/aux");
			TAG_HASH_NONCE = TagHash("BIP0340/nonce");
			TAG_HASH_CHALLENGE = TagHash("BIP0340/challenge");
		}
	}
}
