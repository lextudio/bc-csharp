namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using Properties = Org.BouncyCastle.Utilities.Properties;
using Sm9Engine = Org.BouncyCastle.Crypto.Engines.Sm9Engine;
using Sm9KeyExchange = Org.BouncyCastle.Crypto.Agreement.Sm9KeyExchange;
using Sm9Pairing = Org.BouncyCastle.Math.EC.Sm9.Sm9Pairing;
using Sm9g2Point = Org.BouncyCastle.Math.EC.Sm9.Sm9g2Point;
using Sm9kemExtractor = Org.BouncyCastle.Crypto.Kems.Sm9kemExtractor;

/// <summary>
/// A user's SM9 encryption private key de = [t2]P2, a point of G2
/// (GM/T 0044.4-2016). Carries the master public key and the user's identity,
/// both needed to decapsulate/decrypt (the identity is part of the KDF input),
/// and the hid the KGC derived the key under, which the key exchange relies on
/// to form the peer's Q point.
/// </summary>
/// <remarks>
/// <para>
/// A key additionally records which usage it was derived for - KEM/decryption
/// (<see cref="Sm9EncMasterPrivateKeyParameters.GenerateUserKey"/>), which can be
/// declared further for one of the two (see below), or key exchange
/// (<see cref="Sm9EncMasterPrivateKeyParameters.GenerateExchangeKey"/>)
/// - and the consumers enforce it: the key exchange evaluates the pairing
/// e(R, de) on a peer-supplied point R, so a key that also decapsulates
/// would hand any exchange peer the very pairing oracle on de that the KEM's
/// security argument assumes is unavailable. Keeping the two usages on separate
/// keys (distinct hid, or distinct master keys as the GM/T 0044.5 examples do)
/// is what makes sharing the master key sound.
/// </para><para>
/// A key rebuilt from its encoding (<see cref="Sm9EncPrivateKeyParameters.FromEncoded"/> /
/// <see cref="Sm9EncPrivateKeyParameters.FromEncodedExchangeKey"/>) carries the usage the importer names - the
/// point encoding itself does not record which usage the KGC derived it for -
/// so an importer must claim the usage the key was actually derived under. The
/// rest of what it carries is checked: the point is refused unless it is the key
/// the KGC derives for the identity and hid under the master public key it is
/// imported with. Where the KGC derives an identity's exchange key and its KEM /
/// decryption key under one hid, the two are the same point, and the usage is the
/// one thing that check cannot tell. A declaration for the KEM or for decryption is not
/// recorded by the encoding either: <see cref="Sm9EncPrivateKeyParameters.GetEncoded"/> writes the point alone, so the
/// importer declares the usage again when it rebuilds the key, or the rebuilt key is
/// declared for neither.
/// </para><para>
/// Usage warning: one identity's key should be used for the KEM or for public-key
/// encryption, but not for both. A deployment needing both has its KGC publish a separate hid for
/// each function. A KEM / decryption key can be declared for one of the two when it is derived or
/// imported (<see cref="Sm9EncMasterPrivateKeyParameters.GenerateUserKey"/>,
/// <see cref="Sm9EncPrivateKeyParameters.FromEncoded"/>), and is then
/// refused for the other on every use, its first included. One declared for neither is held to the
/// first of the two it is used for, and refused for the other - see <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/>.</para>
/// </remarks>
public partial class Sm9EncPrivateKeyParameters : AsymmetricKeyParameter, Destroyable {
	/// <summary>
	/// The usage of a KEM / decryption key declared for neither of the two when it was derived or
	/// imported: it is held to the first of them it is used for - see
	/// <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/>.
	/// </summary>
	public const int UsageUnspecified = 0;

	/// <summary>
	/// The use of a key for KEM decapsulation (GM/T 0044.4-2016, clause 6): a usage a key can be
	/// declared for, and one <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/> checks.
	/// </summary>
	public const int UsageKem = 1;

	/// <summary>
	/// The use of a key for public-key decryption (GM/T 0044.4-2016, clause 7): a usage a key can be
	/// declared for, and one <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/> checks.
	/// </summary>
	public const int UsageDecryption = 2;

	/// <summary>
	/// The usage of a key-exchange key (GM/T 0044.3-2016), as
	/// <see cref="Sm9EncMasterPrivateKeyParameters.GenerateExchangeKey"/> derives and
	/// <see cref="Sm9EncPrivateKeyParameters.FromEncodedExchangeKey"/> imports one.
	/// </summary>
	public const int UsageKeyExchange = 3;

	private Sm9g2Point de;

	private volatile bool destroyed;

	private readonly Sm9EncMasterPublicKeyParameters masterPublicKey;

	private readonly byte[] identity;

	private readonly byte hid;

	private readonly int usage;

	// the record of the uses of this key's value, found or made the first time it is checked, and let
	// go by destroy()
	private Sm9KeyUsageGuard.Record usageRecord;

	internal Sm9EncPrivateKeyParameters(Sm9g2Point de, Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity, byte hid, int usage) : base(true) {
		this.de = de;
		this.masterPublicKey = masterPublicKey;
		// cloned here rather than trusted to the caller: destroy() zeroes this array in place, so
		// a caller that handed over its own would find it cleared from under it. The signature
		// sibling has always cloned in its constructor; every caller here happened to clone first.
		this.identity = Arrays.Clone(identity);
		this.hid = hid;
		this.usage = usage;
	}

	/// <summary>
	/// The private point de. A consumer that decapsulates or decrypts with it calls
	/// <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/> first, as <see cref="Sm9kemExtractor"/> and
	/// <see cref="Sm9Engine"/> do when they are handed the key.
	/// </summary>
	/// <remarks>Throws <c>IllegalStateException</c> if this key has been destroyed.</remarks>
	public virtual Sm9g2Point PrivatePoint {
		get {
			return CheckedDe();
		}
	}

	public virtual Sm9EncMasterPublicKeyParameters MasterPublicKey {
		get {
			return masterPublicKey;
		}
	}

	/// <summary>
	/// The private-key generation function identifier hid this key was derived
	/// under - the KGC's published choice, not sensitive.
	/// </summary>
	public virtual byte Hid {
		get {
			return hid;
		}
	}

	/// <summary>
	/// Whether this key was derived for the key exchange
	/// (<see cref="Sm9EncMasterPrivateKeyParameters.GenerateExchangeKey"/>)
	/// rather than for KEM / decryption. <see cref="Sm9KeyExchange"/>
	/// accepts only exchange keys; <see cref="Sm9kemExtractor"/>
	/// and SM9 decryption accept only non-exchange keys.
	/// </summary>
	public virtual bool IsExchangeKey {
		get {
			return usage == UsageKeyExchange;
		}
	}

	/// <summary>
	/// The usage this key was derived or imported for: <see cref="Sm9EncPrivateKeyParameters.UsageKeyExchange"/> for a
	/// key-exchange key, <see cref="Sm9EncPrivateKeyParameters.UsageKem"/> or <see cref="Sm9EncPrivateKeyParameters.UsageDecryption"/> for a KEM / decryption
	/// key declared for one of the two, and <see cref="Sm9EncPrivateKeyParameters.UsageUnspecified"/> for one declared for neither.
	/// </summary>
	public virtual int Usage {
		get {
			return usage;
		}
	}

	/// <summary>
	/// Record that this key is being handed over for <c>usage</c> - <see cref="Sm9EncPrivateKeyParameters.UsageKem"/> or
	/// <see cref="Sm9EncPrivateKeyParameters.UsageDecryption"/> - refusing it if it may not be used for that. The KEM and
	/// decryption entry points (<see cref="Sm9kemExtractor"/>,
	/// <see cref="Sm9Engine"/> and the provider services built on them)
	/// call this when they are handed the key, so the use is recorded then, before the operation
	/// itself runs and whether or not it goes on to succeed. A call made only to find out whether a
	/// use would be accepted records that use as well.
	/// </summary>
	/// <param name="usage">the use about to be made of this key.</param>
	/// <remarks>
	/// <para>
	/// A key declared for one of the two when it was derived or imported is refused for the other,
	/// on its first use as on every later one. Beyond that, a key is held to the first of the two
	/// it is used for, and refused for the other. The key is recognised by its value - its point
	/// and identity - rather than by this object, so the same key rebuilt from its encoding, or
	/// derived again, is held to the same use, whatever usage that object was declared for.
	/// Setting <see cref="Properties.Sm9AllowMultiUse"/> to "true" turns this second check off, and
	/// nothing is recorded while it is set; a declared usage still holds. A destroyed key is not
	/// checked against the record of its value and adds nothing to it, whether it was destroyed before
	/// its first use or since: it can no longer be used for either function, which the operation it is
	/// handed to reports.
	/// </para><para>
	/// The record is kept in memory by the copy of this library in use, and is not kept across a
	/// restart: an application that loads the library once, as most do, keeps one record for its
	/// JVM, while one that loads a separate copy through each of several class loaders keeps a
	/// separate record for each copy. Nor is a key remembered for as long as the process runs: its
	/// record lasts while a key object of its value that has been handed over, and not destroyed
	/// since, is in use, and while it is among the 1024 keys most recently handed over. A key rebuilt
	/// for each use, among more than 1024 keys in use, can be forgotten between two of its uses, and
	/// its next use is then taken as its first; a key declared for one of the two is refused for the
	/// other however often it is rebuilt. The check therefore guards against a key being put to both
	/// uses by mistake within one application; it does not replace using a separate key for each
	/// function.</para><para>Throws <c>IllegalArgumentException</c> if usage is neither of the two, if this is a key-exchange
	/// key, if this key was declared for the other, or if this key has been used for the other.</para>
	/// </remarks>
	public virtual void RecordUsage(int usage) {
		if (usage != UsageKem && usage != UsageDecryption) {
			throw new System.ArgumentException("usage must be USAGE_KEM or USAGE_DECRYPTION");
		}
		if (this.usage == UsageKeyExchange) {
			throw new System.ArgumentException("SM9 key-exchange user key cannot be used for " + UsageName(usage));
		}
		if (this.usage != UsageUnspecified && this.usage != usage) {
			throw new System.ArgumentException("SM9 encryption user key is declared for " + UsageName(this.usage) + " and cannot be used for " + UsageName(usage));
		}
		if (!Sm9KeyUsageGuard.IsOn()) {
			return;
		}
		int held;
		lock (this) {
			// the lock destroy() takes, held until the use is recorded, so that a key destroyed while
			// this runs adds nothing to the record either
			if (destroyed) {
				// a destroyed key cannot be used for either function, which the operation it is handed
				// to reports; checked here, one destroyed after its first use would be refused for the
				// other function instead
				return;
			}
			held = Sm9KeyUsageGuard.Claim(UsageRecord(), usage);
		}
		if (held != usage) {
			throw new System.ArgumentException("SM9 encryption user key has been used for " + UsageName(held) + " in this JVM: key-usage separation refuses it for " + UsageName(usage) + " (set " + Properties.Sm9AllowMultiUse + " to true to turn the check off)");
		}
	}

	// the record of the value of this key, found by the value the first time it is wanted; called
	// with the lock destroy() takes held, and only while this key is not destroyed
	private Sm9KeyUsageGuard.Record UsageRecord() {
		if (usageRecord == null) {
			byte[] point = de.Encoded;
			try {
				usageRecord = Sm9KeyUsageGuard.RecordFor(point, identity);
			}
			finally {
				Arrays.Clear(point);
			}
		}
		return usageRecord;
	}

	private static string UsageName(int usage) {
		return (usage == UsageKem) ? "KEM decapsulation" : "decryption";
	}

	/// <summary>
	/// The identity this key was derived for. Synchronized with <see cref="Sm9EncPrivateKeyParameters.Destroy"/>, which zeroes
	/// the array in place: the flag is set before the clear, but reading a byte the clear has
	/// already written does not order the reader after the flag, so an unsynchronized copy could
	/// return a partly zeroed identity with the flag still reading false.
	/// </summary>
	public virtual byte[] Identity {
		get {
			lock (this) {
				if (destroyed) {
					throw new System.InvalidOperationException("key destroyed");
				}
				return Arrays.Clone(identity);
			}
		}
	}

	/// <summary>
	/// The user's encryption private key point de of G2 in uncompressed form
	/// (0x04 || x || y, 129 bytes). The master public key, identity and hid are
	/// not part of this encoding; supply them via <see cref="Sm9EncPrivateKeyParameters.FromEncoded"/> to rebuild
	/// a usable key (the identity is part of the decryption KDF input, the hid
	/// drives the key exchange's Q-point computation).
	/// </summary>
	public virtual byte[] GetEncoded() {
		return CheckedDe().Encoded;
	}

	/// <summary>
	/// Rebuild a KEM / decryption user key from its bare point encoding. For a key
	/// the KGC derived for the key exchange use <see cref="Sm9EncPrivateKeyParameters.FromEncodedExchangeKey"/>
	/// instead - the usage is the importer's claim (see the class note), and the
	/// consumers enforce whichever is claimed.
	/// </summary>
	/// <remarks>
	/// <para>
	/// The hid is the KGC's published choice and may be any one byte except
	/// <see cref="Sm9EncMasterPrivateKeyParameters.HidExchange"/>, as where the key is
	/// derived: a point formed under
	/// <see cref="Sm9EncMasterPrivateKeyParameters.HidExchange"/> is that identity's
	/// exchange key, so claiming the KEM / decryption usage for it here is the one
	/// combination of usage and hid that names two different keys at once. The claim
	/// is checked against the hid rather than left to stand alone.
	/// </para><para>
	/// The point itself is checked against the master public key, identity and hid, by
	/// the KGC's own relation e([H1(ID || hid, N)]P1 + P_pub-e, de) = e(P_pub-e, P2),
	/// which holds exactly when de = [ke * (H1(ID || hid, N) + ke)^-1]P2 for the ke
	/// behind that P_pub-e. The encoding is the point alone, and the other three arrive
	/// beside it: a point paired with another master public key, or filed under another
	/// identity or hid, is refused with an <c>IllegalArgumentException</c> rather than
	/// imported as a key it is not. The check costs a pairing, several times what
	/// decoding the point costs, G2 subgroup check included, and on a master public
	/// key's first use a second, e(P_pub-e, P2), which the master public key then keeps.</para>
	/// </remarks>
	public static Sm9EncPrivateKeyParameters FromEncoded(byte[] enc, Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity, byte hid) {
		return FromEncoded(enc, masterPublicKey, identity, hid, UsageUnspecified);
	}

	/// <summary>
	/// Rebuild a KEM / decryption user key from its bare point encoding, as
	/// <see cref="Sm9EncPrivateKeyParameters.FromEncoded"/> does, declared for
	/// one of the two. A key declared for <see cref="Sm9EncPrivateKeyParameters.UsageKem"/> or <see cref="Sm9EncPrivateKeyParameters.UsageDecryption"/> is refused
	/// for the other on every use, its first included; <see cref="Sm9EncPrivateKeyParameters.UsageUnspecified"/> declares neither -
	/// see <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/>.
	/// </summary>
	/// <param name="enc">the encoding <see cref="Sm9EncPrivateKeyParameters.GetEncoded"/> writes.</param>
	/// <param name="masterPublicKey">the encryption master public key the key was derived under.</param>
	/// <param name="identity">the identity the key was derived for.</param>
	/// <param name="hid">the hid the KGC derived the key under.</param>
	/// <param name="usage">
	/// <see cref="Sm9EncPrivateKeyParameters.UsageKem"/>, <see cref="Sm9EncPrivateKeyParameters.UsageDecryption"/> or <see cref="Sm9EncPrivateKeyParameters.UsageUnspecified"/>.
	/// </param>
	/// <returns>the rebuilt key.</returns>
	public static Sm9EncPrivateKeyParameters FromEncoded(byte[] enc, Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity, byte hid, int usage) {
		CheckDeclaredUsage(usage);
		Sm9SigPrivateKeyParameters.CheckContext(masterPublicKey, identity);
		Sm9EncMasterPrivateKeyParameters.CheckEncryptionHid(hid);
		return Checked(Sm9g2Point.Decode(enc), masterPublicKey, identity, hid, usage);
	}

	/// <summary>
	/// Rebuild a key-exchange user key from its bare point encoding, under
	/// <see cref="Sm9EncMasterPrivateKeyParameters.HidExchange"/> - the import path for
	/// an exchange party that received its key from the KGC rather than deriving
	/// it in-process via
	/// <see cref="Sm9EncMasterPrivateKeyParameters.GenerateExchangeKey"/>. The
	/// point is checked as <see cref="Sm9EncPrivateKeyParameters.FromEncoded"/> checks it.
	/// </summary>
	public static Sm9EncPrivateKeyParameters FromEncodedExchangeKey(byte[] enc, Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity) {
		return FromEncodedExchangeKey(enc, masterPublicKey, identity, Sm9EncMasterPrivateKeyParameters.HidExchange);
	}

	/// <summary>
	/// Rebuild a key-exchange user key from its bare point encoding under an
	/// explicit hid, for a KGC whose published exchange hid is not
	/// <see cref="Sm9EncMasterPrivateKeyParameters.HidExchange"/> (the official English
	/// edition's GM/T 0044.5 Annex B example runs the exchange under 0x03). The point
	/// is checked as <see cref="Sm9EncPrivateKeyParameters.FromEncoded"/> checks it.
	/// </summary>
	public static Sm9EncPrivateKeyParameters FromEncodedExchangeKey(byte[] enc, Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity, byte hid) {
		Sm9SigPrivateKeyParameters.CheckContext(masterPublicKey, identity);
		return Checked(Sm9g2Point.Decode(enc), masterPublicKey, identity, hid, UsageKeyExchange);
	}

	// the usages a KEM / decryption key can be declared for when it is derived or imported
	internal static void CheckDeclaredUsage(int usage) {
		if (usage != UsageUnspecified && usage != UsageKem && usage != UsageDecryption) {
			throw new System.ArgumentException("usage must be USAGE_UNSPECIFIED, USAGE_KEM or USAGE_DECRYPTION" + " - a key-exchange key comes from generateExchangeKey or fromEncodedExchangeKey");
		}
	}

	// the key de is, once it is checked to be the key the KGC derives for identity and hid under
	// masterPublicKey: e([H1(ID || hid, N)]P1 + P_pub-e, de) = e(P_pub-e, P2). de is secret, and the
	// pairing starts its Miller loop from a random representative of it, as decryption's does
	private static Sm9EncPrivateKeyParameters Checked(Sm9g2Point de, Sm9EncMasterPublicKeyParameters masterPublicKey, byte[] identity, byte hid, int usage) {
		ECPoint q;
		try {
			q = masterPublicKey.RecipientPoint(identity, hid);
		}
		catch (System.ArgumentException e) {
			// Q at infinity: the identity no user key can be derived for under this master key and
			// hid, so no point is its key
			q = null;
		}
		if (q == null || !Sm9Pairing.Pairing(q, de).Equals(masterPublicKey.PairingWithP2())) {
			throw new System.ArgumentException("SM9 encryption private key does not match its master public key, identity and hid");
		}
		return new Sm9EncPrivateKeyParameters(de, masterPublicKey, identity, hid, usage);
	}

	/// <summary>
	/// Destroy this object, dropping its reference to the private point de and
	/// zeroizing the identity.
	/// </summary>
	/// <remarks>
	/// As the point's coordinates are immutable they cannot be zeroized in place;
	/// destruction drops the reference and marks the key destroyed, after which
	/// <see cref="Sm9EncPrivateKeyParameters.PrivatePoint"/>, <see cref="Sm9EncPrivateKeyParameters.GetEncoded"/> and <see cref="Sm9EncPrivateKeyParameters.Identity"/>
	/// throw <c>IllegalStateException</c>. The master public key remains available.
	/// </remarks>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				de = null;
				Arrays.Clear(identity);
				// nor is the record of the value's use held for this object any longer
				usageRecord = null;
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private Sm9g2Point CheckedDe() {
		// the null check catches a destroy() in progress whose flag write is not yet visible;
		// as the point is immutable a non-null snapshot is always the intact pre-destroy value.
		Sm9g2Point value = this.de;
		if (destroyed || value == null) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return value;
	}
}
