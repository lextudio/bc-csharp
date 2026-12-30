namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using Sm9Curve = Org.BouncyCastle.Math.EC.Sm9.Sm9Curve;
using Sm9g2Point = Org.BouncyCastle.Math.EC.Sm9.Sm9g2Point;

/*
 * SM9 encryption master private key ke (GM/T 0044.4-2016). Held by the KGC;
 * derives the master public key P_pub-e = [ke]P1 and users' encryption private
 * keys de = [t2]P2 from their identities.
 */
public partial class Sm9EncMasterPrivateKeyParameters : AsymmetricKeyParameter, Destroyable, ISm9EncUserKeyParametersGenerator {
	/*
	 * The encryption private-key generation function identifier hid, 0x03 - the
	 * value used by the GM/T 0044.5-2016 Annex C/D worked examples (and, note,
	 * by the official English edition's Annex B key exchange example).
	 * <p>
	 * hid is not fixed by the standard: GM/T 0044.3-2016 defines it as the
	 * "identifier of the encryption private key generating function, denoted by
	 * one byte", which the KGC chooses and publishes. These constants are the
	 * two identifier values the published GM/T 0044 examples use, and the
	 * defaults here; the explicit-hid entry points take whatever value a KGC
	 * publishes, the one exception being that a KEM or decryption key may not be
	 * derived under {@link #HID_EXCHANGE}, which names the other function.
	 */
	public const byte HID = unchecked((byte)(0x03));

	/*
	 * The key-exchange private-key generation function identifier hid, 0x02, as
	 * used by the Chinese edition of the GM/T 0044.5-2016 Annex B worked example
	 * (the official English edition of the same annex chose 0x03 - see the hid
	 * note on {@link #HID}; the KGC's published choice governs).
	 * <p>
	 * Key exchange runs on the encryption master key: a single master key may
	 * serve both key exchange and KEM / public-key encryption. That sharing is
	 * the design of GM/T 0044, not a caller-side shortcut - GM/T 0044.3-2016 6.1
	 * names the protocol's own inputs as the encryption public key P_pub-e and
	 * the encryption private key de. The hid is folded into the derivation
	 * (t1 = H1(identity || hid, N) + ke, see {@link #generateUserKey(byte[], byte)}),
	 * so when the KGC publishes distinct hids for the two functions the user
	 * keys obtained under them are as independent as keys for two different
	 * identities. If the two collide on one master key, a user's exchange key
	 * and decryption key are the identical G2 point - and since the exchange
	 * pairs that point with a peer-supplied value, any peer would gain the
	 * pairing oracle on de that the KEM's security argument assumes away. The
	 * API therefore derives the two usages as distinct key objects
	 * ({@link #generateUserKey(byte[], byte)} vs
	 * {@link #generateExchangeKey(byte[])}) which the consumers mutually
	 * reject; a KGC whose lifecycles differ should prefer separate master keys
	 * outright, as the GM/T 0044.5 worked examples themselves do.
	 */
	public const byte HID_EXCHANGE = unchecked((byte)(0x02));

	private BigInteger ke;

	private volatile bool destroyed;

	private readonly Sm9EncMasterPublicKeyParameters publicParams;

	public Sm9EncMasterPrivateKeyParameters(BigInteger ke) : base(true) {
		if (ke == null) {
			throw new System.ArgumentNullException(null, "ke cannot be null");
		}
		if (ke.Signum() <= 0 || ke.CompareTo(Sm9Curve.N) >= 0) {
			throw new System.ArgumentException("ke must be in [1, N-1]");
		}
		this.ke = ke;
		this.publicParams = new Sm9EncMasterPublicKeyParameters(Sm9Curve.MultiplySecure(Sm9Curve.P1, ke).Normalize());
	}

	public virtual Sm9EncMasterPublicKeyParameters GetPublicKeyParameters() {
		return publicParams;
	}

	/*
	 * The master private key ke as a 32-byte big-endian scalar.
	 */
	public virtual byte[] GetEncoded() {
		return BigIntegers.AsUnsignedByteArray(32, CheckedKe());
	}

	public static Sm9EncMasterPrivateKeyParameters FromEncoded(byte[] enc) {
		Sm9KeyDerivation.CheckScalarEncoding(enc);
		return new Sm9EncMasterPrivateKeyParameters(new BigInteger(1, enc));
	}

	/*
	 * Rebuild a master private key and check it against the master public key its KGC
	 * published. A key decoded from its scalar alone always agrees with the public key it
	 * derives from that scalar, so a stale or substituted scalar - still 32 bytes, still in
	 * [1, N-1] - imports as a well-formed key pair that is simply not the KGC's, and every user
	 * key it then issues is consistent with that wrong public key, and imports under it;
	 * comparing against the published one is the check the import of a user key cannot make.
	 */
	public static Sm9EncMasterPrivateKeyParameters FromEncoded(byte[] enc, Sm9EncMasterPublicKeyParameters publicKey) {
		if (publicKey == null) {
			throw new System.ArgumentNullException(null, "publicKey cannot be null");
		}
		Sm9EncMasterPrivateKeyParameters key = FromEncoded(enc);
		if (!Arrays.AreEqual(key.GetPublicKeyParameters().GetEncoded(), publicKey.GetEncoded())) {
			key.Destroy();
			throw new System.ArgumentException("SM9 master private key does not match its master public key");
		}
		return key;
	}

	/*
	 * Derive the KEM / decryption private key de = [t2]P2 (a G2 point) for the
	 * user identified by {@code identity} under the given hid (GM/T 0044.4-2016):
	 * t1 = H1(identity||hid, N) + ke; if t1 = 0 the master key must be regenerated;
	 * otherwise t2 = ke*t1^-1. The derived key records the hid it was formed
	 * under. For a key-exchange user key use
	 * {@link #generateExchangeKey(byte[])} - the two usages are kept on
	 * separate keys and the consumers enforce it.
	 * <p>
	 * The hid is the KGC's published choice and may be any one byte, with one
	 * exception: {@link #HID_EXCHANGE} names the key exchange's generation function,
	 * and a KEM / decryption key derived under it would be the identical G2 point as
	 * the exchange key of the same identity - the collision the separate usages exist
	 * to prevent (see {@link #HID_EXCHANGE}), reached without the consumers' usage
	 * check ever being consulted. A KGC publishing neither of these two values
	 * separates its own functions by publishing two values of its own.
	 * <p>
	 * <b>Usage warning:</b> the key this returns should be used for the KEM or for
	 * public-key encryption, but not for both. A KGC offering both functions publishes a
	 * separate hid for each and calls this once per function, as it already does for the
	 * key exchange, so that the two keys are distinct.
	 */
	public virtual Sm9EncPrivateKeyParameters GenerateUserKey(byte[] identity, byte hid) {
		return GenerateUserKey(identity, hid, Sm9EncPrivateKeyParameters.USAGE_UNSPECIFIED);
	}

	/*
	 * Derive the KEM / decryption private key of the user identified by {@code identity} under the
	 * given hid, as {@link #generateUserKey(byte[], byte)} does, declared for one of the two. A key
	 * declared for {@link SM9EncPrivateKeyParameters#USAGE_KEM} or
	 * {@link SM9EncPrivateKeyParameters#USAGE_DECRYPTION} is refused for the other on every use, its
	 * first included; {@link SM9EncPrivateKeyParameters#USAGE_UNSPECIFIED} declares neither - see
	 * {@link SM9EncPrivateKeyParameters#recordUsage(int)}.
	 *
	 * @param identity the user's identity.
	 * @param hid the hid the KGC publishes for the function the key serves.
	 * @param usage {@link SM9EncPrivateKeyParameters#USAGE_KEM},
	 * {@link SM9EncPrivateKeyParameters#USAGE_DECRYPTION} or
	 * {@link SM9EncPrivateKeyParameters#USAGE_UNSPECIFIED}.
	 * @return the user's key.
	 */
	public virtual Sm9EncPrivateKeyParameters GenerateUserKey(byte[] identity, byte hid, int usage) {
		Sm9EncPrivateKeyParameters.CheckDeclaredUsage(usage);
		CheckEncryptionHid(hid);
		return GenerateKey(identity, hid, usage);
	}

	/*
	 * Derive the key-exchange private key of the user identified by {@code identity}
	 * (GM/T 0044.3-2016), under {@link #HID_EXCHANGE} - the hid the standard's
	 * Chinese-edition worked example publishes for the exchange.
	 */
	public virtual Sm9EncPrivateKeyParameters GenerateExchangeKey(byte[] identity) {
		return GenerateKey(identity, HID_EXCHANGE, Sm9EncPrivateKeyParameters.USAGE_KEY_EXCHANGE);
	}

	/*
	 * Derive the key-exchange private key of the user identified by {@code identity}
	 * under an explicit hid, for a KGC whose published exchange hid is not
	 * {@link #HID_EXCHANGE} (the official English edition's Annex B example
	 * runs the exchange under 0x03, on its own master key).
	 * <p>
	 * A master key that issues exchange keys under {@link #HID} issues them as the
	 * identical points as its KEM / decryption keys, so it must serve the exchange
	 * alone - which is how the example that needs this overload is written. Where
	 * one master key serves both functions the KGC publishes two hids, and the
	 * no-argument {@link #generateExchangeKey(byte[])} is the call to make.
	 */
	public virtual Sm9EncPrivateKeyParameters GenerateExchangeKey(byte[] identity, byte hid) {
		return GenerateKey(identity, hid, Sm9EncPrivateKeyParameters.USAGE_KEY_EXCHANGE);
	}

	private Sm9EncPrivateKeyParameters GenerateKey(byte[] identity, byte hid, int usage) {
		Sm9SigPrivateKeyParameters.CheckContext(publicParams, identity);
		// t2 = ke * (H1(identity || hid, N) + ke)^-1 mod N, in the constant-time arithmetic the
		// signature derivation shares
		BigInteger t2 = Sm9KeyDerivation.T2(CheckedKe(), identity, hid, "SM9 encryption master key must be regenerated for this identity");
		Sm9g2Point de = Sm9Curve.P2.Multiply(t2);
		return new Sm9EncPrivateKeyParameters(de, publicParams, identity, hid, usage);
	}

	/*
	 * The hid of a KEM / decryption user key, which HID_EXCHANGE cannot be: a key
	 * derived under the exchange's generation function is the exchange key of that
	 * identity, whatever usage the resulting object claims.
	 * <p>
	 * That is the one value this refuses, and it is a rule about this API's own two named
	 * constants rather than about the KGC's choice: a KGC that publishes neither is separating
	 * its two functions by publishing two values of its own, which is what the rule exists to
	 * make it do.
	 */
	internal static void CheckEncryptionHid(byte hid) {
		if (hid == HID_EXCHANGE) {
			throw new System.ArgumentException("hid must not be HID_EXCHANGE (0x02) for a KEM or decryption user key - that hid names the key exchange");
		}
	}

	/*
	 * Destroy this object, dropping its reference to the master secret ke.
	 * <p>
	 * As {@link BigInteger} is immutable the secret value cannot be zeroized in place;
	 * destruction drops the reference and marks the key destroyed, after which
	 * {@link #getEncoded()} and {@link #generateUserKey(byte[], byte)} throw
	 * {@link IllegalStateException}. The public key parameters remain available.
	 */
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				ke = null;
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private BigInteger CheckedKe() {
		// the null check catches a destroy() in progress whose flag write is not yet visible;
		// as BigInteger is immutable a non-null snapshot is always the intact pre-destroy value.
		BigInteger value = this.ke;
		if (destroyed || value == null) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return value;
	}
}
