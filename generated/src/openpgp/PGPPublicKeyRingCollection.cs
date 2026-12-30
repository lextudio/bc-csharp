namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using Longs = Org.BouncyCastle.Utilities.Longs;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Often a PGP key ring file is made up of a succession of master/sub-key key rings.
 * If you want to read an entire public key file in one hit this is the class for you.
 */
public partial class PgpPublicKeyRingCollection : global::Org.BouncyCastle.Utilities.IIterable<PgpPublicKeyRing> {
	private Map<long?, PgpPublicKeyRing> pubRings = new HashMap<long?, PgpPublicKeyRing>();

	private List<long?> order = new ArrayList<long?>();

	private PgpPublicKeyRingCollection(Map<long?, PgpPublicKeyRing> pubRings, List<long?> order) {
		this.pubRings = pubRings;
		this.order = order;
	}

	public PgpPublicKeyRingCollection(byte[] encoding, IKeyFingerPrintCalculator fingerPrintCalculator) : this(new ByteArrayInputStream(encoding), fingerPrintCalculator) {
	}

	/*
	 * Build a PGPPublicKeyRingCollection from the passed in input stream.
	 *
	 * @param in input stream containing data
	 * @throws IOException if a problem parsing the base stream occurs
	 * @throws PGPException if an object is encountered which isn't a PGPPublicKeyRing
	 */
	public PgpPublicKeyRingCollection(InputStream @in, IKeyFingerPrintCalculator fingerPrintCalculator) {
		PgpObjectFactory pgpFact = new PgpObjectFactory(@in, fingerPrintCalculator);
		object obj;
		while ((obj = pgpFact.NextObject()) != null) {
			// Marker packets must be ignored
			if (obj is PgpMarker || obj is PgpPadding) {
				continue;
			}
			if (!(obj is PgpPublicKeyRing)) {
				throw new PgpException(obj.GetType().GetName() + " found where PGPPublicKeyRing expected");
			}
			PgpPublicKeyRing pgpPub = (PgpPublicKeyRing)obj;
			long? key = Longs.ValueOf(pgpPub.GetPublicKey().KeyId);
			pubRings.Put(key, pgpPub);
			order.Add(key);
		}
	}

	public PgpPublicKeyRingCollection(Collection<PgpPublicKeyRing> collection) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> it = collection.Iterator();
		while (it.HasNext()) {
			PgpPublicKeyRing pgpPub = (PgpPublicKeyRing)it.Next();
			long? key = Longs.ValueOf(pgpPub.GetPublicKey().KeyId);
			pubRings.Put(key, pgpPub);
			order.Add(key);
		}
	}

	/*
	 * Return the number of rings in this collection.
	 *
	 * @return size of the collection
	 */
	public virtual int Size() {
		return order.Size();
	}

	/*
	 * return the public key rings making up this collection.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> GetKeyRings() {
		return pubRings.Values().Iterator();
	}

	/*
	 * Return an iterator of the key rings associated with the passed in userID.
	 *
	 * @param userID the user ID to be matched.
	 * @return an iterator (possibly empty) of key rings which matched.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> GetKeyRings(string userID) {
		return GetKeyRings(userID, false, false);
	}

	/*
	 * Return an iterator of the key rings associated with the passed in userID.
	 * <p>
	 *
	 * @param userID       the user ID to be matched.
	 * @param matchPartial if true userID need only be a substring of an actual ID string to match.
	 * @return an iterator (possibly empty) of key rings which matched.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> GetKeyRings(string userID, bool matchPartial) {
		return GetKeyRings(userID, matchPartial, false);
	}

	/*
	 * Return an iterator of the key rings associated with the passed in userID.
	 * <p>
	 *
	 * @param userID       the user ID to be matched.
	 * @param matchPartial if true userID need only be a substring of an actual ID string to match.
	 * @param ignoreCase   if true case is ignored in user ID comparisons.
	 * @return an iterator (possibly empty) of key rings which matched.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> GetKeyRings(string userID, bool matchPartial, bool ignoreCase) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> it = this.GetKeyRings();
		List<PgpPublicKeyRing> rings = new ArrayList<PgpPublicKeyRing>();
		if (ignoreCase) {
			userID = Strings.ToLowerCase(userID);
		}
		while (it.HasNext()) {
			PgpPublicKeyRing pubRing = (PgpPublicKeyRing)it.Next();
			global::Org.BouncyCastle.Sharpen.Iterator<string> uIt = Org.BouncyCastle.Sharpen.NetCollections.From(pubRing.GetPublicKey().GetUserIds(), (global::Org.BouncyCastle.Sharpen.Iterator<string>)null);
			while (uIt.HasNext()) {
				string next = (string)uIt.Next();
				if (ignoreCase) {
					next = Strings.ToLowerCase(next);
				}
				if (matchPartial) {
					if (next.IndexOfOrdinal(userID) >= 0) {
						rings.Add(pubRing);
					}
				}
				else {
					if (next.Equals(userID)) {
						rings.Add(pubRing);
					}
				}
			}
		}
		return rings.Iterator();
	}

	/*
	 * Return the PGP public key associated with the given key id.
	 *
	 * @param keyID if of the PGP public key
	 * @return the PGP public key
	 */
	public virtual PgpPublicKey GetPublicKey(long keyID) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> it = this.GetKeyRings();
		while (it.HasNext()) {
			PgpPublicKeyRing pubRing = (PgpPublicKeyRing)it.Next();
			PgpPublicKey pub = pubRing.GetPublicKey(keyID);
			if (pub != null) {
				return pub;
			}
		}
		return null;
	}

	/*
	 * Return the public key ring which contains the key referred to by keyID.
	 *
	 * @param keyID key ID to match against
	 * @return the public key ring
	 */
	public virtual PgpPublicKeyRing GetPublicKeyRing(long keyID) {
		long? id = Longs.ValueOf(keyID);
		if (pubRings.ContainsKey(id)) {
			return (PgpPublicKeyRing)pubRings.Get(id);
		}
		global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> it = this.GetKeyRings();
		while (it.HasNext()) {
			PgpPublicKeyRing pubRing = (PgpPublicKeyRing)it.Next();
			PgpPublicKey pub = pubRing.GetPublicKey(keyID);
			if (pub != null) {
				return pubRing;
			}
		}
		return null;
	}

	/*
	 * Return the PGP public key associated with the given key fingerprint.
	 *
	 * @param fingerprint the public key fingerprint to match against.
	 * @return the PGP public key matching fingerprint.
	 */
	public virtual PgpPublicKey GetPublicKey(byte[] fingerprint) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> it = this.GetKeyRings();
		while (it.HasNext()) {
			PgpPublicKeyRing pubRing = (PgpPublicKeyRing)it.Next();
			PgpPublicKey pub = pubRing.GetPublicKey(fingerprint);
			if (pub != null) {
				return pub;
			}
		}
		return null;
	}

	/*
	 * Return the public key ring which contains the key associated with the given key fingerprint.
	 *
	 * @param fingerprint the public key fingerprint to match against.
	 * @return the PGP public key ring containing the PGP public key matching fingerprint.
	 */
	public virtual PgpPublicKeyRing GetPublicKeyRing(byte[] fingerprint) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> it = this.GetKeyRings();
		while (it.HasNext()) {
			PgpPublicKeyRing pubRing = (PgpPublicKeyRing)it.Next();
			PgpPublicKey pub = pubRing.GetPublicKey(fingerprint);
			if (pub != null) {
				return pubRing;
			}
		}
		return null;
	}

	/*
	 * Return any keys carrying a signature issued by the key represented by keyID.
	 *
	 * @param keyID the key id to be matched against.
	 * @return an iterator (possibly empty) of PGPPublicKey objects carrying signatures from keyID.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> GetKeysWithSignaturesBy(long keyID) {
		List<PgpPublicKey> keysWithSigs = new ArrayList<PgpPublicKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> it = this.Iterator(); it.HasNext(); ) {
			PgpPublicKeyRing k = (PgpPublicKeyRing)it.Next();
			for (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> keyIt = Org.BouncyCastle.Sharpen.NetCollections.From(k.GetKeysWithSignaturesBy(keyID), (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey>)null); keyIt.HasNext(); ) {
				keysWithSigs.Add(keyIt.Next());
			}
		}
		return keysWithSigs.Iterator();
	}

	/*
	 * Return true if a key matching the passed in key ID is present, false otherwise.
	 *
	 * @param keyID key ID to look for.
	 * @return true if keyID present, false otherwise.
	 */
	public virtual bool Contains(long keyID) {
		return GetPublicKey(keyID) != null;
	}

	/*
	 * Return true if a key matching the passed in fingerprint is present, false otherwise.
	 *
	 * @param fingerprint hte key fingerprint to look for.
	 * @return true if keyID present, false otherwise.
	 */
	public virtual bool Contains(byte[] fingerprint) {
		return GetPublicKey(fingerprint) != null;
	}

	public virtual byte[] GetEncoded() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut);
		return bOut.ToByteArray();
	}

	public virtual void Encode(OutputStream outStream) {
		BcpgOutputStream @out = BcpgOutputStream.Wrap(outStream);
		global::Org.BouncyCastle.Sharpen.Iterator<long?> it = order.Iterator();
		while (it.HasNext()) {
			PgpPublicKeyRing sr = (PgpPublicKeyRing)pubRings.Get(it.Next());
			sr.Encode(@out);
		}
	}

	/*
	 * Return a new collection object containing the contents of the passed in collection and
	 * the passed in public key ring.
	 *
	 * @param ringCollection the collection the ring to be added to.
	 * @param publicKeyRing  the key ring to be added.
	 * @return a new collection merging the current one with the passed in ring.
	 * @throws IllegalArgumentException if the keyID for the passed in ring is already present.
	 */
	public static PgpPublicKeyRingCollection AddPublicKeyRing(PgpPublicKeyRingCollection ringCollection, PgpPublicKeyRing publicKeyRing) {
		long? key = Longs.ValueOf(publicKeyRing.GetPublicKey().KeyId);
		if (ringCollection.pubRings.ContainsKey(key)) {
			throw new System.ArgumentException("Collection already contains a key with a keyID for the passed in ring.");
		}
		Map<long?, PgpPublicKeyRing> newPubRings = new HashMap<long?, PgpPublicKeyRing>(ringCollection.pubRings);
		List<long?> newOrder = new ArrayList<long?>(ringCollection.order);
		newPubRings.Put(key, publicKeyRing);
		newOrder.Add(key);
		return new PgpPublicKeyRingCollection(newPubRings, newOrder);
	}

	/*
	 * Return a new collection object containing the contents of this collection with
	 * the passed in public key ring removed.
	 *
	 * @param ringCollection the collection the ring to be removed from.
	 * @param publicKeyRing  the key ring to be removed.
	 * @return a new collection not containing the passed in ring.
	 * @throws IllegalArgumentException if the keyID for the passed in ring not present.
	 */
	public static PgpPublicKeyRingCollection RemovePublicKeyRing(PgpPublicKeyRingCollection ringCollection, PgpPublicKeyRing publicKeyRing) {
		long? key = Longs.ValueOf(publicKeyRing.GetPublicKey().KeyId);
		if (!ringCollection.pubRings.ContainsKey(key)) {
			throw new System.ArgumentException("Collection does not contain a key with a keyID for the passed in ring.");
		}
		Map<long?, PgpPublicKeyRing> newPubRings = new HashMap<long?, PgpPublicKeyRing>(ringCollection.pubRings);
		List<long?> newOrder = new ArrayList<long?>(ringCollection.order);
		newPubRings.Remove(key);
		for (int i = 0; i < newOrder.Size(); i++) {
			long? r = (long?)newOrder.Get(i);
			if (r.LongValue() == key.LongValue()) {
				newOrder.Remove(i);
				break;
			}
		}
		return new PgpPublicKeyRingCollection(newPubRings, newOrder);
	}

	/*
	 * Support method for Iterable where available.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKeyRing> Iterator() {
		return new KeyRingIterator<PgpPublicKeyRing>(order, pubRings);
	}
}
