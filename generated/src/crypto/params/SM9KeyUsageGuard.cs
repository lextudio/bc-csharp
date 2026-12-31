namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Properties = Org.BouncyCastle.Utilities.Properties;
using SM3Digest = Org.BouncyCastle.Crypto.Digests.SM3Digest;

/// <summary>
/// The record, kept in memory by this copy of the library, of which of the SM9 KEM and SM9 public-key
/// decryption each SM9 encryption user key has been used for - see
/// <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/>. The record is static state of this class, so
/// each class loader that loads its own copy of the library keeps a record of its own.
/// </summary>
/// <remarks>
/// <para>
/// A key is recognised by its value rather than by its object, so the same key rebuilt as a new
/// object finds the record its earlier objects made. The value itself is not kept: a record is
/// found by an SM3 digest of the key's point and identity, which the point cannot be recovered from.
/// Taking the digest draws on no random source.
/// </para><para>
/// A record lives as long as any key object that has been checked against it and not destroyed since,
/// and the <c>#RECENT</c> records most recently checked are held besides, so that a key rebuilt for
/// each use is still recognised between its uses. Nothing else is held, however many keys pass through.</para>
/// </remarks>
internal sealed partial class Sm9KeyUsageGuard {
	/// <summary>
	/// Whether a key may serve both functions when <see cref="Properties.Sm9AllowMultiUse"/> is not
	/// set - the default the property overrides either way.
	/// </summary>
	private const bool ALLOW_MULTI_USE_DEFAULT = false;

	/// <summary>
	/// How many of the most recently checked records are held beyond the key objects that hold them.
	/// The javadoc of <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/> and the release notes give
	/// this number.
	/// </summary>
	internal const int RECENT = 1024;

	// record -> WeakReference(record): each record is filed under itself, so its entry lasts exactly
	// as long as the record does
	private static readonly WeakHashMap<object, object> records = new WeakHashMap<object, object>();

	// the records most recently checked, in a ring through this sentinel, newest first: recent.next
	// is the newest and recent.prev the oldest. A ring of its own rather than an access-ordered
	// LinkedHashMap, which is Java 1.4 API, as this class is built for Java 1.3 as well
	private static readonly Sm9KeyUsageGuard.Record recent = new Sm9KeyUsageGuard.Record();

	private static int recentCount;

	private Sm9KeyUsageGuard() {
	}

	/// <summary>
	/// Whether the check applies to the calling thread now: it does unless
	/// <see cref="Properties.Sm9AllowMultiUse"/> is set.
	/// </summary>
	internal static bool IsOn() {
		return !Properties.IsOverrideSet(Properties.Sm9AllowMultiUse, ALLOW_MULTI_USE_DEFAULT);
	}

	/// <summary>The record of the key with this point encoding and identity, made if there is none.</summary>
	internal static Sm9KeyUsageGuard.Record RecordFor(byte[] point, byte[] identity) {
		Sm9KeyUsageGuard.Record made = new Sm9KeyUsageGuard.Record(Fingerprint(point, identity));
		lock (typeof(Sm9KeyUsageGuard)) {
			WeakReference<object> @ref = (WeakReference<object>)(object)records.Get(made);
			Sm9KeyUsageGuard.Record record = (@ref == null) ? null : (Sm9KeyUsageGuard.Record)@ref.Get();
			if (record == null) {
				// a record that has gone took its entry with it, being the entry's key as well as its
				// value, so this files the new record rather than replacing the value of a dying entry
				record = made;
				records.Put(record, new WeakReference<object>(record));
			}
			return record;
		}
	}

	/// <summary>
	/// Hold the key the record is for to usage - <see cref="Sm9EncPrivateKeyParameters.UsageKem"/> or
	/// <see cref="Sm9EncPrivateKeyParameters.UsageDecryption"/> - unless it is held to another already. The
	/// one caller, <see cref="Sm9EncPrivateKeyParameters.RecordUsage"/>, refuses any other usage first:
	/// USAGE_UNSPECIFIED marks a record held to neither, so it is never claimed.
	/// </summary>
	/// <returns>the usage the key is held to after the call: usage, or the one it was held to before.</returns>
	internal static int Claim(Sm9KeyUsageGuard.Record record, int usage) {
		lock (typeof(Sm9KeyUsageGuard)) {
			Touch(record);
			if (record.usage == Sm9EncPrivateKeyParameters.UsageUnspecified) {
				record.usage = usage;
			}
			return record.usage;
		}
	}

	// under the class lock: make the record the newest of those held, letting go of the oldest once
	// more than RECENT are
	private static void Touch(Sm9KeyUsageGuard.Record record) {
		if (record.next != null) {
			Unlink(record);
		}
		record.next = recent.next;
		record.prev = recent;
		recent.next.prev = record;
		recent.next = record;
		if (++recentCount > RECENT) {
			Unlink(recent.prev);
		}
	}

	// under the class lock: take the record out of the ring
	private static void Unlink(Sm9KeyUsageGuard.Record record) {
		record.prev.next = record.next;
		record.next.prev = record.prev;
		record.next = null;
		record.prev = null;
		recentCount--;
	}

	// SM3 over the point, of fixed length, and the identity. No key of the guard's own goes in: the
	// point is secret already, so only a holder of the key can form the digest
	private static byte[] Fingerprint(byte[] point, byte[] identity) {
		SM3Digest digest = new SM3Digest();
		digest.BlockUpdate(point, 0, point.Length);
		digest.BlockUpdate(identity, 0, identity.Length);
		byte[] @out = new byte[digest.GetDigestSize()];
		digest.DoFinal(@out, 0);
		return @out;
	}

	/// <summary>
	/// What one key value has been used for, found by its fingerprint. The usage and the ring links are
	/// read and written under the class lock.
	/// </summary>
	internal sealed partial class Record {
		internal readonly byte[] fingerprint;

		internal readonly int hash;

		// USAGE_UNSPECIFIED until the key is first held to one of the two
		internal int usage = Sm9EncPrivateKeyParameters.UsageUnspecified;

		// the neighbours in the ring of recent records, both null while the record is not in it
		internal Sm9KeyUsageGuard.Record next;

		internal Sm9KeyUsageGuard.Record prev;

		// the ring's sentinel, which is no key's record
		internal Record() {
			this.fingerprint = null;
			this.hash = 0;
			this.next = this;
			this.prev = this;
		}

		internal Record(byte[] fingerprint) {
			this.fingerprint = fingerprint;
			this.hash = Arrays.HashCode(fingerprint);
		}

		public override bool Equals(object o) {
			return o is Sm9KeyUsageGuard.Record && Arrays.AreEqual(fingerprint, ((Sm9KeyUsageGuard.Record)o).fingerprint);
		}

		public override int GetHashCode() {
			return hash;
		}
	}
}
