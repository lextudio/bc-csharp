namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using Longs = Org.BouncyCastle.Utilities.Longs;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>
/// Often a PGP key ring file is made up of a succession of master/sub-key key rings.
/// If you want to read an entire secret key file in one hit this is the class for you.
/// </summary>
public partial class PgpSecretKeyRingCollection : global::Org.BouncyCastle.Utilities.IIterable<PgpSecretKeyRing> {
	private Map<long?, PgpSecretKeyRing> secretRings = new HashMap<long?, PgpSecretKeyRing>();

	private List<long?> order = new ArrayList<long?>();

	private PgpSecretKeyRingCollection(Map<long?, PgpSecretKeyRing> secretRings, List<long?> order) {
		this.secretRings = secretRings;
		this.order = order;
	}

	public PgpSecretKeyRingCollection(byte[] encoding, IKeyFingerPrintCalculator fingerPrintCalculator) : this(new ByteArrayInputStream(encoding), fingerPrintCalculator) {
	}

	/// <summary>Build a PGPSecretKeyRingCollection from the passed in input stream.</summary>
	/// <param name="in">input stream containing data</param>
	/// <exception cref="PgpException">if an object is encountered which isn't a PGPSecretKeyRing</exception>
	/// <remarks>Throws <c>IOException</c> if a problem parsing the base stream occurs</remarks>
	public PgpSecretKeyRingCollection(InputStream @in, IKeyFingerPrintCalculator fingerPrintCalculator) {
		PgpObjectFactory pgpFact = new PgpObjectFactory(@in, fingerPrintCalculator);
		object obj;
		while ((obj = pgpFact.NextObject()) != null) {
			// Marker packets must be ignored
			if (obj is PgpMarker || obj is PgpPadding) {
				continue;
			}
			if (!(obj is PgpSecretKeyRing)) {
				throw new PgpException(obj.GetType().GetName() + " found where PGPSecretKeyRing expected");
			}
			PgpSecretKeyRing pgpSecret = (PgpSecretKeyRing)obj;
			long? key = Longs.ValueOf(pgpSecret.PublicKey.KeyId);
			secretRings.Put(key, pgpSecret);
			order.Add(key);
		}
	}

	public PgpSecretKeyRingCollection(Collection<PgpSecretKeyRing> collection) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> it = collection.Iterator();
		while (it.HasNext()) {
			PgpSecretKeyRing pgpSecret = (PgpSecretKeyRing)it.Next();
			long? key = Longs.ValueOf(pgpSecret.PublicKey.KeyId);
			secretRings.Put(key, pgpSecret);
			order.Add(key);
		}
	}

	/// <summary>Return the number of rings in this collection.</summary>
	/// <returns>size of the collection</returns>
	public virtual int Size() {
		return order.Size();
	}

	/// <summary>return the secret key rings making up this collection.</summary>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> KeyRings {
		get {
			return secretRings.Values().Iterator();
		}
	}

	/// <summary>Return an iterator of the key rings associated with the passed in userID.</summary>
	/// <param name="userID">the user ID to be matched.</param>
	/// <returns>an iterator (possibly empty) of key rings which matched.</returns>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> GetKeyRings(string userID) {
		return GetKeyRings(userID, false, false);
	}

	/// <summary>Return an iterator of the key rings associated with the passed in userID.</summary>
	/// <param name="userID">the user ID to be matched.</param>
	/// <param name="matchPartial">if true userID need only be a substring of an actual ID string to match.</param>
	/// <returns>an iterator (possibly empty) of key rings which matched.</returns>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> GetKeyRings(string userID, bool matchPartial) {
		return GetKeyRings(userID, matchPartial, false);
	}

	/// <summary>Return an iterator of the key rings associated with the passed in userID.</summary>
	/// <param name="userID">the user ID to be matched.</param>
	/// <param name="matchPartial">if true userID need only be a substring of an actual ID string to match.</param>
	/// <param name="ignoreCase">if true case is ignored in user ID comparisons.</param>
	/// <returns>an iterator (possibly empty) of key rings which matched.</returns>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> GetKeyRings(string userID, bool matchPartial, bool ignoreCase) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> it = this.KeyRings;
		List<PgpSecretKeyRing> rings = new ArrayList<PgpSecretKeyRing>();
		if (ignoreCase) {
			userID = Strings.ToLowerCase(userID);
		}
		while (it.HasNext()) {
			PgpSecretKeyRing secRing = (PgpSecretKeyRing)it.Next();
			global::Org.BouncyCastle.Sharpen.Iterator<string> uIt = Org.BouncyCastle.Sharpen.NetCollections.From(secRing.SecretKey.UserIds, (global::Org.BouncyCastle.Sharpen.Iterator<string>)null);
			while (uIt.HasNext()) {
				string next = (string)uIt.Next();
				if (ignoreCase) {
					next = Strings.ToLowerCase(next);
				}
				if (matchPartial) {
					if (next.IndexOfOrdinal(userID) >= 0) {
						rings.Add(secRing);
					}
				}
				else {
					if (next.Equals(userID)) {
						rings.Add(secRing);
					}
				}
			}
		}
		return rings.Iterator();
	}

	/// <summary>Return the PGP secret key associated with the given key id.</summary>
	/// <param name="keyID">id of the secret key</param>
	/// <returns>the secret key</returns>
	public virtual PgpSecretKey GetSecretKey(long keyID) {
		global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> it = this.KeyRings;
		while (it.HasNext()) {
			PgpSecretKeyRing secRing = (PgpSecretKeyRing)it.Next();
			PgpSecretKey sec = secRing.GetSecretKey(keyID);
			if (sec != null) {
				return sec;
			}
		}
		return null;
	}

	/// <summary>Return the secret key ring which contains the key referred to by keyID.</summary>
	/// <param name="keyID">id of a secret key</param>
	/// <returns>the secret key ring</returns>
	public virtual PgpSecretKeyRing GetSecretKeyRing(long keyID) {
		long? id = Longs.ValueOf(keyID);
		if (secretRings.ContainsKey(id)) {
			return (PgpSecretKeyRing)secretRings.Get(id);
		}
		global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> it = this.KeyRings;
		while (it.HasNext()) {
			PgpSecretKeyRing secretRing = (PgpSecretKeyRing)it.Next();
			PgpSecretKey secret = secretRing.GetSecretKey(keyID);
			if (secret != null) {
				return secretRing;
			}
		}
		return null;
	}

	/// <summary>Return true if a key matching the passed in key ID is present, false otherwise.</summary>
	/// <param name="keyID">key ID to look for.</param>
	/// <returns>true if keyID present, false otherwise.</returns>
	public virtual bool Contains(long keyID) {
		return GetSecretKey(keyID) != null;
	}

	public virtual byte[] Encoded {
		get {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			this.Encode(bOut);
			return bOut.ToByteArray();
		}
	}

	public virtual void Encode(OutputStream outStream) {
		BcpgOutputStream @out = BcpgOutputStream.Wrap(outStream);
		global::Org.BouncyCastle.Sharpen.Iterator<long?> it = order.Iterator();
		while (it.HasNext()) {
			PgpSecretKeyRing sr = (PgpSecretKeyRing)secretRings.Get(it.Next());
			sr.Encode(@out);
		}
	}

	/// <summary>
	/// Return a new collection object containing the contents of the passed in collection and
	/// the passed in secret key ring.
	/// </summary>
	/// <param name="ringCollection">the collection the ring to be added to.</param>
	/// <param name="secretKeyRing">the key ring to be added.</param>
	/// <returns>a new collection merging the current one with the passed in ring.</returns>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if the keyID for the passed in ring is already present.
	/// </remarks>
	public static PgpSecretKeyRingCollection AddSecretKeyRing(PgpSecretKeyRingCollection ringCollection, PgpSecretKeyRing secretKeyRing) {
		long? key = Longs.ValueOf(secretKeyRing.PublicKey.KeyId);
		if (ringCollection.secretRings.ContainsKey(key)) {
			throw new System.ArgumentException("Collection already contains a key with a keyID for the passed in ring.");
		}
		Map<long?, PgpSecretKeyRing> newSecretRings = new HashMap<long?, PgpSecretKeyRing>(ringCollection.secretRings);
		List<long?> newOrder = new ArrayList<long?>(ringCollection.order);
		newSecretRings.Put(key, secretKeyRing);
		newOrder.Add(key);
		return new PgpSecretKeyRingCollection(newSecretRings, newOrder);
	}

	/// <summary>
	/// Return a new collection object containing the contents of this collection with
	/// the passed in secret key ring removed.
	/// </summary>
	/// <param name="ringCollection">the collection the ring to be removed from.</param>
	/// <param name="secretKeyRing">the key ring to be removed.</param>
	/// <returns>a new collection merging the current one with the passed in ring.</returns>
	/// <remarks>Throws <c>IllegalArgumentException</c> if the keyID for the passed in ring is not present.</remarks>
	public static PgpSecretKeyRingCollection RemoveSecretKeyRing(PgpSecretKeyRingCollection ringCollection, PgpSecretKeyRing secretKeyRing) {
		long? key = Longs.ValueOf(secretKeyRing.PublicKey.KeyId);
		if (!ringCollection.secretRings.ContainsKey(key)) {
			throw new System.ArgumentException("Collection does not contain a key with a keyID for the passed in ring.");
		}
		Map<long?, PgpSecretKeyRing> newSecretRings = new HashMap<long?, PgpSecretKeyRing>(ringCollection.secretRings);
		List<long?> newOrder = new ArrayList<long?>(ringCollection.order);
		newSecretRings.Remove(key);
		for (int i = 0; i < newOrder.Size(); i++) {
			long? r = (long?)newOrder.Get(i);
			if (r.LongValue() == key.LongValue()) {
				newOrder.Remove(i);
				break;
			}
		}
		return new PgpSecretKeyRingCollection(newSecretRings, newOrder);
	}

	/// <summary>Support method for Iterable where available.</summary>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKeyRing> Iterator() {
		return new KeyRingIterator<PgpSecretKeyRing>(order, secretRings);
	}
}
