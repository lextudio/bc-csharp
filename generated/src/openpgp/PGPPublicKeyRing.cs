namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using ArmoredInputException = Org.BouncyCastle.Bcpg.ArmoredInputException;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using IUserDataPacket = Org.BouncyCastle.Bcpg.IUserDataPacket;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using Longs = Org.BouncyCastle.Utilities.Longs;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using TrustPacket = Org.BouncyCastle.Bcpg.TrustPacket;

/// <summary>Class to hold a single master public key and its subkeys.</summary>
/// <remarks>
/// Often PGP keyring files consist of multiple master keys, if you are trying to process
/// or construct one of these you should use the PGPPublicKeyRingCollection class.
/// </remarks>
public partial class PgpPublicKeyRing : PgpKeyRing, global::Org.BouncyCastle.Utilities.IIterable<PgpPublicKey> {
	private static readonly Logger LOG = Logger.GetLogger((typeof(PgpPublicKeyRing)).GetName());

	internal List<PgpPublicKey> keys;

	public PgpPublicKeyRing(byte[] encoding, IKeyFingerPrintCalculator fingerPrintCalculator) : this(new ByteArrayInputStream(encoding), fingerPrintCalculator) {
	}

	/// <summary>
	/// Base constructor from a list of keys representing a public key ring (a master key and its
	/// associated sub-keys).
	/// </summary>
	/// <param name="pubKeys">the list of keys making up the ring.</param>
	public PgpPublicKeyRing(List<PgpPublicKey> pubKeys) {
		this.keys = CheckKeys(pubKeys);
	}

	public PgpPublicKeyRing(InputStream @in, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.keys = new ArrayList<PgpPublicKey>();
		BcpgInputStream pIn = BcpgInputStream.Wrap(@in);
		int initialTag = pIn.SkipMarkerAndPaddingPackets();
		if (initialTag != IPacketTags.PUBLIC_KEY && initialTag != IPacketTags.PublicSubkey) {
			throw new System.IO.IOException("public key ring doesn't start with public key tag: " + "tag 0x" + Integer.ToHexString(initialTag));
		}
		PublicKeyPacket pubPk = ReadPublicKeyPacket(pIn);
		TrustPacket trustPk = PgpKeyRing.ReadOptionalTrustPacket(pIn);
		// direct signatures and revocations
		List<PgpSignature> keySigs = PgpKeyRing.ReadSignaturesAndTrust(pIn);
		List<IUserDataPacket> ids = new ArrayList<IUserDataPacket>();
		List<TrustPacket> idTrusts = new ArrayList<TrustPacket>();
		List<List<PgpSignature>> idSigs = new ArrayList<List<PgpSignature>>();
		PgpKeyRing.ReadUserIDs(pIn, ids, idTrusts, idSigs);
		try {
			keys.Add(new PgpPublicKey(pubPk, trustPk, keySigs, ids, idTrusts, idSigs, fingerPrintCalculator));
			// Read subkeys
			while (((int)pIn.NextPacketTag()) == IPacketTags.PublicSubkey) {
				// unrecognizable subkeys, where the packet can be loaded, will be ignored.
				PgpPublicKey publicKey = ReadSubkey(pIn, fingerPrintCalculator);
				if (publicKey != null) {
					keys.Add(publicKey);
				}
			}
		}
		catch (PgpException e) {
			throw Exceptions.IoException("processing exception: " + Strings.Of(e), e);
		}
	}

	private static List<PgpPublicKey> CheckKeys(List<PgpPublicKey> keys) {
		List<PgpPublicKey> rv = new ArrayList<PgpPublicKey>(keys.Size());
		for (int i = 0; i != keys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)keys.Get(i);
			if (i == 0) {
				if (!k.IsMasterKey) {
					throw new System.ArgumentException("key 0 must be a master key");
				}
			}
			else {
				if (k.IsMasterKey) {
					throw new System.ArgumentException("key 0 can be only master key");
				}
			}
			rv.Add(k);
		}
		return rv;
	}

	/// <summary>Return the first public key in the ring.</summary>
	/// <value>PGPPublicKey</value>
	public override PgpPublicKey PublicKey {
		get {
			return (PgpPublicKey)keys.Get(0);
		}
	}

	/// <summary>
	/// Return the public key referred to by the passed in keyID if it
	/// is present.
	/// </summary>
	/// <param name="keyID">the full keyID of the key of interest.</param>
	/// <returns>PGPPublicKey with matching keyID, null if it is not present.</returns>
	public override PgpPublicKey GetPublicKey(long keyID) {
		for (int i = 0; i != keys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)keys.Get(i);
			if (keyID == k.KeyId) {
				return k;
			}
		}
		return null;
	}

	/// <summary>
	/// Return the public key with the passed in fingerprint if it
	/// is present.
	/// </summary>
	/// <param name="fingerprint">the full fingerprint of the key of interest.</param>
	/// <returns>PGPPublicKey with the matching fingerprint, null if it is not present.</returns>
	public override PgpPublicKey GetPublicKey(byte[] fingerprint) {
		for (int i = 0; i != keys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)keys.Get(i);
			if (k.HasFingerprint(fingerprint)) {
				return k;
			}
		}
		return null;
	}

	public override PgpPublicKey GetPublicKey(KeyIdentifier identifier) {
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = keys.Iterator(); it.HasNext(); ) {
			PgpPublicKey k = (PgpPublicKey)it.Next();
			if (identifier.MatchesExplicit(k.GetKeyIdentifier())) {
				return k;
			}
		}
		return null;
	}

	public override global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> GetPublicKeys(KeyIdentifier identifier) {
		List<PgpPublicKey> matches = new ArrayList<PgpPublicKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = keys.Iterator(); it.HasNext(); ) {
			PgpPublicKey k = (PgpPublicKey)it.Next();
			if (identifier.MatchesExplicit(k.GetKeyIdentifier())) {
				matches.Add(k);
			}
		}
		return matches.Iterator();
	}

	/// <summary>Return any keys carrying a signature issued by the key represented by keyID.</summary>
	/// <param name="keyID">the key id to be matched against.</param>
	/// <returns>an iterator (possibly empty) of PGPPublicKey objects carrying signatures from keyID.</returns>
	public override System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey> GetKeysWithSignaturesBy(long keyID) {
		List<PgpPublicKey> keysWithSigs = new ArrayList<PgpPublicKey>();
		for (int i = 0; i != keys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)keys.Get(i);
			global::Org.BouncyCastle.Sharpen.Iterator<PgpSignature> sigIt = Org.BouncyCastle.Sharpen.NetCollections.From(k.GetSignaturesForKeyID(keyID), (global::Org.BouncyCastle.Sharpen.Iterator<PgpSignature>)null);
			if (sigIt.HasNext()) {
				keysWithSigs.Add(k);
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey, PgpPublicKey>(keysWithSigs.Iterator());
	}

	public override global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> GetKeysWithSignaturesBy(KeyIdentifier identifier) {
		List<PgpPublicKey> keysWithSigs = new ArrayList<PgpPublicKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = keys.Iterator(); it.HasNext(); ) {
			PgpPublicKey k = (PgpPublicKey)it.Next();
			global::Org.BouncyCastle.Sharpen.Iterator<PgpSignature> sigIt = k.GetSignaturesForKey(identifier);
			if (sigIt.HasNext()) {
				keysWithSigs.Add(k);
			}
		}
		return keysWithSigs.Iterator();
	}

	/// <summary>Return an iterator containing all the public keys.</summary>
	/// <value>Iterator</value>
	public override System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey> PublicKeys {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey, PgpPublicKey>(Collections.UnmodifiableList(keys).Iterator());
		}
	}

	/// <summary>Support method for Iterable where available.</summary>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> Iterator() {
		return Org.BouncyCastle.Sharpen.NetCollections.From(PublicKeys, (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey>)null);
	}

	public override byte[] GetEncoded() {
		return GetEncoded(PacketFormat.Roundtrip);
	}

	public override byte[] GetEncoded(PacketFormat format) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, format);
		this.Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}

	/// <summary>Return an encoding of the key ring, with trust packets stripped out if forTransfer is true.</summary>
	/// <param name="forTransfer">if the purpose of encoding is to send key to other users.</param>
	/// <returns>a encoded byte array representing the key.</returns>
	/// <remarks>Throws <c>IOException</c> in case of encoding error.</remarks>
	public virtual byte[] GetEncoded(bool forTransfer) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut, forTransfer);
		return bOut.ToByteArray();
	}

	/// <summary>Return the number of keys in the key ring.</summary>
	/// <returns>number of keys (master key + subkey).</returns>
	public override int Count {
		get {
			return keys.Size();
		}
	}

	public override void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		Encode(outStream_, false);
	}

	/// <summary>Encode the key ring to outStream, with trust packets stripped out if forTransfer is true.</summary>
	/// <param name="outStream">stream to write the key encoding to.</param>
	/// <param name="forTransfer">if the purpose of encoding is to send key to other users.</param>
	/// <remarks>Throws <c>IOException</c> in case of encoding error.</remarks>
	public virtual void Encode(OutputStream outStream, bool forTransfer) {
		for (int i = 0; i != keys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)keys.Get(i);
			k.Encode(outStream, forTransfer);
		}
	}

	/// <summary>
	/// Return a copy of this key ring carrying only the underlying public-key
	/// packets — user IDs, user-attribute packets, trust packets, key
	/// certifications and subkey-binding signatures are all dropped from every
	/// key in the ring.
	/// </summary>
	/// <param name="fingerPrintCalculator">
	/// calculator providing the digest support to
	///                              compute the key fingerprints of the copies.
	/// </param>
	/// <returns>
	/// a new <c>PGPPublicKeyRing</c> containing minimal copies of every
	///         key in the original ring, in the same order.
	/// </returns>
	/// <exception cref="PgpException">if any packet is faulty, or the required calculations fail.</exception>
	/// <remarks>
	/// Convenience wrapper that walks the ring and calls
	/// <see cref="PgpPublicKey.CopyMinimal"/> on each entry. Typical use cases:
	/// producing a minimal key ring for OpenPGP v6 revocation-certificate
	/// distribution, stripping irrelevant data from a key downloaded from a
	/// key server, GDPR-style stripping of user identity data, or wire-size
	/// reduction. Issue #1400.
	/// </remarks>
	public virtual PgpPublicKeyRing CopyMinimal(IKeyFingerPrintCalculator fingerPrintCalculator) {
		List<PgpPublicKey> minimal = new ArrayList<PgpPublicKey>(this.keys.Size());
		for (int i = 0; i != this.keys.Size(); i++) {
			minimal.Add(((PgpPublicKey)this.keys.Get(i)).CopyMinimal(fingerPrintCalculator));
		}
		return new PgpPublicKeyRing(minimal);
	}

	/// <summary>
	/// Returns a new key ring with the public key passed in
	/// either added or replacing an existing one.
	/// </summary>
	/// <param name="pubRing">the public key ring to be modified</param>
	/// <param name="pubKey">the public key to be inserted.</param>
	/// <returns>a new keyRing</returns>
	public static PgpPublicKeyRing InsertPublicKey(PgpPublicKeyRing pubRing, PgpPublicKey pubKey) {
		List<PgpPublicKey> keys = new ArrayList<PgpPublicKey>(pubRing.keys);
		bool found = false;
		bool masterFound = false;
		for (int i = 0; i != keys.Size(); i++) {
			PgpPublicKey key = (PgpPublicKey)keys.Get(i);
			if (key.KeyId == pubKey.KeyId) {
				found = true;
				keys.Set(i, pubKey);
			}
			if (key.IsMasterKey) {
				masterFound = true;
			}
		}
		if (!found) {
			if (pubKey.IsMasterKey) {
				if (masterFound) {
					throw new System.ArgumentException("cannot add a master key to a ring that already has one");
				}
				keys.Add(0, pubKey);
			}
			else {
				keys.Add(pubKey);
			}
		}
		return new PgpPublicKeyRing(keys);
	}

	/// <summary>
	/// Returns a new key ring with the public key passed in
	/// removed from the key ring.
	/// </summary>
	/// <param name="pubRing">the public key ring to be modified</param>
	/// <param name="pubKey">the public key to be removed.</param>
	/// <returns>a new keyRing, null if pubKey is not found.</returns>
	public static PgpPublicKeyRing RemovePublicKey(PgpPublicKeyRing pubRing, PgpPublicKey pubKey) {
		int count = pubRing.keys.Size();
		long keyID = pubKey.KeyId;
		ArrayList<PgpPublicKey> result = new ArrayList<PgpPublicKey>(count);
		bool found = false;
		for (int i = 0; i < count; ++i) {
			PgpPublicKey key = (PgpPublicKey)pubRing.keys.Get(i);
			if (key.KeyId == keyID) {
				found = true;
				continue;
			}
			result.Add(key);
		}
		if (!found) {
			return null;
		}
		return new PgpPublicKeyRing(result);
	}

	internal static PublicKeyPacket ReadPublicKeyPacket(BcpgInputStream @in) {
		Packet packet = @in.ReadPacket();
		if (!(packet is PublicKeyPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		return (PublicKeyPacket)packet;
	}

	internal static PgpPublicKey ReadSubkey(BcpgInputStream @in, IKeyFingerPrintCalculator fingerPrintCalculator) {
		try {
			PublicKeyPacket pk = ReadPublicKeyPacket(@in);
			TrustPacket kTrust = PgpKeyRing.ReadOptionalTrustPacket(@in);
			// PGP 8 actually leaves out the signature.
			List<PgpSignature> sigList = PgpKeyRing.ReadSignaturesAndTrust(@in);
			return new PgpPublicKey(pk, kTrust, sigList, fingerPrintCalculator);
		}
		catch (System.IO.EndOfStreamException e) {
			throw e;
		}
		catch (ArmoredInputException e) {
			throw e;
		}
		catch (System.IO.IOException e) {
			// Skip unrecognizable subkey
			if (LOG.IsLoggable(Level.FINE)) {
				LOG.Fine("skipping unknown subkey: " + e.Message);
			}
			return null;
		}
	}

	/// <summary>
	/// Join two copies of the same certificate.
	/// The certificates must have the same primary key, but may carry different subkeys, user-ids and signatures.
	/// The resulting certificate will carry the sum of both certificates subkeys, user-ids and signatures.
	/// </summary>
	/// <param name="first">local copy of the certificate</param>
	/// <param name="second">remote copy of the certificate (e.g. from a key server)</param>
	/// <returns>joined key ring</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>
	/// This method will ignore trust packets on the second copy of the certificate and instead
	/// copy the local certificate's trust packets to the joined certificate.
	/// </remarks>
	public static PgpPublicKeyRing Join(PgpPublicKeyRing first, PgpPublicKeyRing second) {
		return Join(first, second, false, false);
	}

	/// <summary>
	/// Join two copies of the same certificate.
	/// The certificates must have the same primary key, but may carry different subkeys, user-ids and signatures.
	/// The resulting certificate will carry the sum of both certificates subkeys, user-ids and signatures.
	/// </summary>
	/// <param name="first">local copy of the certificate</param>
	/// <param name="second">remote copy of the certificate (e.g. from a key server)</param>
	/// <param name="joinTrustPackets">
	/// if true, trust packets from the second certificate copy will be carried over into the joined certificate
	/// </param>
	/// <param name="allowSubkeySigsOnNonSubkey">if true, the resulting joined certificate may carry subkey signatures on its primary key</param>
	/// <returns>joined certificate</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>
	/// For each subkey holds: If joinTrustPackets is set to true and the second key is carrying a trust packet,
	/// the trust packet will be copied to the joined key.
	/// Otherwise, the joined key will carry the trust packet of the local copy.
	/// </remarks>
	public static PgpPublicKeyRing Join(PgpPublicKeyRing first, PgpPublicKeyRing second, bool joinTrustPackets, bool allowSubkeySigsOnNonSubkey) {
		if (!second.PublicKey.HasFingerprint(first.PublicKey.Fingerprint)) {
			throw new System.ArgumentException("Cannot merge certificates with differing primary keys.");
		}
		// second's keys by ID, in second's order, the first carrying an ID kept as getPublicKey(long) would return it
		Map<long?, PgpPublicKey> secondKeys = new LinkedHashMap<long?, PgpPublicKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> it = second.Iterator(); it.HasNext(); ) {
			PgpPublicKey key = (PgpPublicKey)it.Next();
			long? keyId = Longs.ValueOf(key.KeyId);
			if (!secondKeys.ContainsKey(keyId)) {
				secondKeys.Put(keyId, key);
			}
		}
		Set<long?> joinedKeys = new HashSet<long?>();
		List<PgpPublicKey> merged = new ArrayList<PgpPublicKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> it = first.Iterator(); it.HasNext(); ) {
			PgpPublicKey key = (PgpPublicKey)it.Next();
			long? keyId = Longs.ValueOf(key.KeyId);
			PgpPublicKey copy = (PgpPublicKey)secondKeys.Get(keyId);
			if (copy != null) {
				merged.Add(PgpPublicKey.Join(key, copy, joinTrustPackets, allowSubkeySigsOnNonSubkey));
				joinedKeys.Add(keyId);
			}
			else {
				merged.Add(key);
			}
		}
		// the keys only second carries, in the order it carries them
		for (global::Org.BouncyCastle.Sharpen.Iterator<Map.Entry<long?, PgpPublicKey>> it = secondKeys.EntrySet().Iterator(); it.HasNext(); ) {
			Map.Entry<long?, PgpPublicKey> entry = (Map.Entry<long?, PgpPublicKey>)it.Next();
			if (!joinedKeys.Contains(entry.GetKey())) {
				merged.Add((PgpPublicKey)entry.GetValue());
			}
		}
		return new PgpPublicKeyRing(merged);
	}
}
