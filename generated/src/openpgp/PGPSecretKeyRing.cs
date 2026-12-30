namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using ArmoredInputException = Org.BouncyCastle.Bcpg.ArmoredInputException;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using IUserDataPacket = Org.BouncyCastle.Bcpg.IUserDataPacket;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;
using SecretSubkeyPacket = Org.BouncyCastle.Bcpg.SecretSubkeyPacket;
using TrustPacket = Org.BouncyCastle.Bcpg.TrustPacket;

/*
 * Class to hold a single master secret key and its subkeys.
 * <p>
 * Often PGP keyring files consist of multiple master keys, if you are trying to process
 * or construct one of these you should use the {@link PGPSecretKeyRingCollection} class.
 */
public partial class PgpSecretKeyRing : PgpKeyRing, global::Org.BouncyCastle.Utilities.IIterable<PgpSecretKey> {
	private static readonly Logger LOG = Logger.GetLogger((typeof(PgpSecretKeyRing)).GetName());

	internal List<PgpSecretKey> keys;

	internal List<PgpPublicKey> extraPubKeys;

	private static List<PgpSecretKey> CheckKeys(List<PgpSecretKey> keys) {
		List<PgpSecretKey> rv = new ArrayList<PgpSecretKey>(keys.Size());
		for (int i = 0; i != keys.Size(); i++) {
			PgpSecretKey k = (PgpSecretKey)keys.Get(i);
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

	/*
	 * Base constructor from a list of keys representing a secret key ring (a master key and its
	 * associated sub-keys).
	 *
	 * @param secKeys the list of keys making up the ring.
	 */
	public PgpSecretKeyRing(List<PgpSecretKey> secKeys) : this(CheckKeys(secKeys), new ArrayList<PgpPublicKey>()) {
	}

	private PgpSecretKeyRing(List<PgpSecretKey> keys, List<PgpPublicKey> extraPubKeys) {
		this.keys = keys;
		this.extraPubKeys = extraPubKeys;
	}

	public PgpSecretKeyRing(byte[] encoding, IKeyFingerPrintCalculator fingerPrintCalculator) : this(new ByteArrayInputStream(encoding), fingerPrintCalculator) {
	}

	public PgpSecretKeyRing(InputStream @in, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.keys = new ArrayList<PgpSecretKey>();
		this.extraPubKeys = new ArrayList<PgpPublicKey>();
		BcpgInputStream pIn = BcpgInputStream.Wrap(@in);
		int initialTag = pIn.SkipMarkerAndPaddingPackets();
		if (initialTag != IPacketTags.SECRET_KEY && initialTag != IPacketTags.SECRET_SUBKEY) {
			throw new System.IO.IOException("secret key ring doesn't start with secret key tag: " + "tag 0x" + Integer.ToHexString(initialTag));
		}
		SecretKeyPacket secret = (SecretKeyPacket)pIn.ReadPacket();
		//
		// ignore GPG comment packets if found.
		//
		while (((int)pIn.NextPacketTag()) == IPacketTags.EXPERIMENTAL_2) {
			pIn.ReadPacket();
		}
		TrustPacket trust = PgpKeyRing.ReadOptionalTrustPacket(pIn);
		// revocation and direct signatures
		List<PgpSignature> keySigs = PgpKeyRing.ReadSignaturesAndTrust(pIn);
		List<IUserDataPacket> ids = new ArrayList<IUserDataPacket>();
		List<TrustPacket> idTrusts = new ArrayList<TrustPacket>();
		List<List<PgpSignature>> idSigs = new ArrayList<List<PgpSignature>>();
		PgpKeyRing.ReadUserIDs(pIn, ids, idTrusts, idSigs);
		keys.Add(new PgpSecretKey(secret, new PgpPublicKey(secret.PublicKeyPacket, trust, keySigs, ids, idTrusts, idSigs, fingerPrintCalculator)));
		// Read subkeys
		while (((int)pIn.NextPacketTag()) == IPacketTags.SECRET_SUBKEY || ((int)pIn.NextPacketTag()) == IPacketTags.PUBLIC_SUBKEY) {
			try {
				if (((int)pIn.NextPacketTag()) == IPacketTags.SECRET_SUBKEY) {
					SecretSubkeyPacket sub = (SecretSubkeyPacket)pIn.ReadPacket();
					//
					// ignore GPG comment packets if found.
					//
					while (((int)pIn.NextPacketTag()) == IPacketTags.EXPERIMENTAL_2) {
						pIn.ReadPacket();
					}
					TrustPacket subTrust = PgpKeyRing.ReadOptionalTrustPacket(pIn);
					List<PgpSignature> sigList = PgpKeyRing.ReadSignaturesAndTrust(pIn);
					keys.Add(new PgpSecretKey(sub, new PgpPublicKey(sub.PublicKeyPacket, subTrust, sigList, fingerPrintCalculator)));
				}
				else {
					PublicSubkeyPacket sub = (PublicSubkeyPacket)pIn.ReadPacket();
					TrustPacket subTrust = PgpKeyRing.ReadOptionalTrustPacket(pIn);
					List<PgpSignature> sigList = PgpKeyRing.ReadSignaturesAndTrust(pIn);
					extraPubKeys.Add(new PgpPublicKey(sub, subTrust, sigList, fingerPrintCalculator));
				}
			}
			catch (System.IO.EndOfStreamException e) {
				throw e;
			}
			catch (ArmoredInputException e) {
				throw e;
			}
			catch (System.IO.IOException e) {
				// skip sub-keys with unrecognized algorithms to be upwards compatible
				if (LOG.IsLoggable(Level.FINE)) {
					LOG.Fine("skipping unknown subkey: " + e.Message);
				}
			}
		}
	}

	/*
	 * Return the public key for the master key.
	 *
	 * @return PGPPublicKey
	 */
	public override PgpPublicKey GetPublicKey() {
		return ((PgpSecretKey)keys.Get(0)).PublicKey;
	}

	/*
	 * Return the public key referred to by the passed in keyID if it
	 * is present.
	 *
	 * @param keyID the full keyID of the key of interest.
	 * @return PGPPublicKey with matching keyID, null if it is not present.
	 */
	public override PgpPublicKey GetPublicKey(long keyID) {
		PgpSecretKey key = GetSecretKey(keyID);
		if (key != null) {
			return key.PublicKey;
		}
		for (int i = 0; i != extraPubKeys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)extraPubKeys.Get(i);
			if (keyID == k.KeyId) {
				return k;
			}
		}
		return null;
	}

	/*
	 * Return the public key with the passed in fingerprint if it
	 * is present.
	 *
	 * @param fingerprint the full fingerprint of the key of interest.
	 * @return PGPPublicKey with the matching fingerprint, null if it is not present.
	 */
	public override PgpPublicKey GetPublicKey(byte[] fingerprint) {
		PgpSecretKey key = GetSecretKey(fingerprint);
		if (key != null) {
			return key.PublicKey;
		}
		for (int i = 0; i != extraPubKeys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)extraPubKeys.Get(i);
			if (k.HasFingerprint(fingerprint)) {
				return k;
			}
		}
		return null;
	}

	public override PgpPublicKey GetPublicKey(KeyIdentifier identifier) {
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = keys.Iterator(); it.HasNext(); ) {
			PgpSecretKey k = (PgpSecretKey)it.Next();
			if (k.PublicKey != null && identifier.MatchesExplicit(k.GetKeyIdentifier())) {
				return k.PublicKey;
			}
		}
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = extraPubKeys.Iterator(); it.HasNext(); ) {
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
			PgpSecretKey k = (PgpSecretKey)it.Next();
			if (k.PublicKey != null && identifier.MatchesExplicit(k.GetKeyIdentifier())) {
				matches.Add(k.PublicKey);
			}
		}
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = extraPubKeys.Iterator(); it.HasNext(); ) {
			PgpPublicKey k = (PgpPublicKey)it.Next();
			if (identifier.MatchesExplicit(k.GetKeyIdentifier())) {
				matches.Add(k);
			}
		}
		return matches.Iterator();
	}

	public virtual PgpSecretKey GetSecretKey(KeyIdentifier identifier) {
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = keys.Iterator(); it.HasNext(); ) {
			PgpSecretKey k = (PgpSecretKey)it.Next();
			if (identifier.MatchesExplicit(k.GetKeyIdentifier())) {
				return k;
			}
		}
		return null;
	}

	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey> GetSecretKeys(KeyIdentifier identifier) {
		List<PgpSecretKey> matches = new ArrayList<PgpSecretKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = keys.Iterator(); it.HasNext(); ) {
			PgpSecretKey k = (PgpSecretKey)it.Next();
			if (identifier.MatchesExplicit(k.GetKeyIdentifier())) {
				matches.Add(k);
			}
		}
		return matches.Iterator();
	}

	/*
	 * Return any keys carrying a signature issued by the key represented by keyID.
	 *
	 * @param keyID the key id to be matched against.
	 * @return an iterator (possibly empty) of PGPPublicKey objects carrying signatures from keyID.
	 */
	public override System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey> GetKeysWithSignaturesBy(long keyID) {
		List<PgpPublicKey> keysWithSigs = new ArrayList<PgpPublicKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> keyIt = Org.BouncyCastle.Sharpen.NetCollections.From(GetPublicKeys(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey>)null); keyIt.HasNext(); ) {
			PgpPublicKey k = (PgpPublicKey)keyIt.Next();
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
			PgpSecretKey k = (PgpSecretKey)it.Next();
			if (k.PublicKey == null) {
				continue;
			}
			global::Org.BouncyCastle.Sharpen.Iterator<PgpSignature> sigIt = k.PublicKey.GetSignaturesForKey(identifier);
			if (sigIt.HasNext()) {
				keysWithSigs.Add(k.PublicKey);
			}
		}
		for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = extraPubKeys.Iterator(); it.HasNext(); ) {
			PgpPublicKey k = (PgpPublicKey)it.Next();
			global::Org.BouncyCastle.Sharpen.Iterator<PgpSignature> sigIt = k.GetSignaturesForKey(identifier);
			if (sigIt.HasNext()) {
				keysWithSigs.Add(k);
			}
		}
		return keysWithSigs.Iterator();
	}

	/*
	 * Return an iterator containing all the public keys.
	 *
	 * @return Iterator
	 */
	public override System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey> GetPublicKeys() {
		List<PgpPublicKey> pubKeys = new ArrayList<PgpPublicKey>();
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(GetSecretKeys(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey>)null); it.HasNext(); ) {
			PgpPublicKey key = ((PgpSecretKey)it.Next()).PublicKey;
			pubKeys.Add(key);
		}
		pubKeys.AddAll(extraPubKeys);
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey, PgpPublicKey>(Collections.UnmodifiableList(pubKeys).Iterator());
	}

	/*
	 * Return the master private key.
	 *
	 * @return PGPSecretKey
	 */
	public virtual PgpSecretKey GetSecretKey() {
		return (PgpSecretKey)keys.Get(0);
	}

	/*
	 * Return an iterator containing all the secret keys.
	 *
	 * @return Iterator
	 */
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey> GetSecretKeys() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey, PgpSecretKey>(Collections.UnmodifiableList(keys).Iterator());
	}

	/*
	 * Return the secret key referred to by the passed in keyID if it
	 * is present.
	 *
	 * @param keyID the full keyID of the key of interest.
	 * @return PGPSecretKey with matching keyID, null if it is not present.
	 */
	public virtual PgpSecretKey GetSecretKey(long keyID) {
		for (int i = 0; i != keys.Size(); i++) {
			PgpSecretKey k = (PgpSecretKey)keys.Get(i);
			if (keyID == k.KeyId) {
				return k;
			}
		}
		return null;
	}

	/*
	 * Return the secret key associated with the passed in fingerprint if it
	 * is present.
	 *
	 * @param fingerprint the full fingerprint of the key of interest.
	 * @return PGPSecretKey with the matching fingerprint, null if it is not present.
	 */
	public virtual PgpSecretKey GetSecretKey(byte[] fingerprint) {
		for (int i = 0; i != keys.Size(); i++) {
			PgpSecretKey k = (PgpSecretKey)keys.Get(i);
			if (k.PublicKey.HasFingerprint(fingerprint)) {
				return k;
			}
		}
		return null;
	}

	/*
	 * Return an iterator of the public keys in the secret key ring that
	 * have no matching private key. At the moment only personal certificate data
	 * appears in this fashion.
	 *
	 * @return iterator of unattached, or extra, public keys.
	 */
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey> GetExtraPublicKeys() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey, PgpPublicKey>(Collections.UnmodifiableList(extraPubKeys).Iterator());
	}

	/*
	 * Return the number of keys in the key ring.
	 *
	 * @return number of keys (master key + subkey).
	 */
	public override int Count {
		get {
			return keys.Size();
		}
	}

	/*
	 * Return the OpenPGP certificate (Transferable Public Key) of this key.
	 *
	 * @return certificate
	 */
	public virtual PgpPublicKeyRing ToCertificate() {
		List<PgpPublicKey> pubKeys = new ArrayList<PgpPublicKey>();
		global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(GetPublicKeys(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey>)null);
		while (it.HasNext()) {
			pubKeys.Add(it.Next());
		}
		return new PgpPublicKeyRing(pubKeys);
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

	public override void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		for (int i = 0; i != keys.Size(); i++) {
			PgpSecretKey k = (PgpSecretKey)keys.Get(i);
			k.Encode(outStream_);
		}
		for (int i = 0; i != extraPubKeys.Size(); i++) {
			PgpPublicKey k = (PgpPublicKey)extraPubKeys.Get(i);
			k.Encode(outStream_);
		}
	}

	/*
	 * Support method for Iterable where available.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey> Iterator() {
		return Org.BouncyCastle.Sharpen.NetCollections.From(GetSecretKeys(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey>)null);
	}

	/*
	 * Replace the public key set on the secret ring with the corresponding key off the public ring.
	 *
	 * @param secretRing secret ring to be changed.
	 * @param publicRing public ring containing the new public key set.
	 */
	public static PgpSecretKeyRing ReplacePublicKeys(PgpSecretKeyRing secretRing, PgpPublicKeyRing publicRing) {
		List<PgpSecretKey> newList = new ArrayList<PgpSecretKey>(secretRing.keys.Size());
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey> it = secretRing.keys.Iterator(); it.HasNext(); ) {
			PgpSecretKey sk = (PgpSecretKey)it.Next();
			PgpPublicKey pk = publicRing.GetPublicKey(sk.KeyId);
			newList.Add(PgpSecretKey.ReplacePublicKey(sk, pk));
		}
		List<PgpPublicKey> extras = new ArrayList<PgpPublicKey>(secretRing.extraPubKeys.Size());
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> it = secretRing.extraPubKeys.Iterator(); it.HasNext(); ) {
			PgpPublicKey extra = (PgpPublicKey)it.Next();
			PgpPublicKey pk = publicRing.GetPublicKey(extra.KeyId);
			extras.Add(pk != null ? pk : extra);
		}
		return new PgpSecretKeyRing(newList, extras);
	}

	/*
	 * Either replace the public key on the corresponding secret key in the key ring if present,
	 * or insert the public key as an extra public key in case that the secret ring does not
	 * contain the corresponding secret key.
	 *
	 * @param secretRing secret key ring
	 * @param publicKey  public key to insert or replace
	 * @return secret key ring
	 */
	public static PgpSecretKeyRing InsertOrReplacePublicKey(PgpSecretKeyRing secretRing, PgpPublicKey publicKey) {
		PgpSecretKey secretKey = secretRing.GetSecretKey(publicKey.KeyId);
		if (secretKey != null) {
			List<PgpSecretKey> newList = new ArrayList<PgpSecretKey>(secretRing.keys.Size());
			for (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(secretRing.GetSecretKeys(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey>)null); it.HasNext(); ) {
				PgpSecretKey sk = (PgpSecretKey)it.Next();
				if (sk.KeyId == publicKey.KeyId) {
					sk = PgpSecretKey.ReplacePublicKey(secretKey, publicKey);
				}
				newList.Add(sk);
			}
			return new PgpSecretKeyRing(newList, new ArrayList<PgpPublicKey>(secretRing.extraPubKeys));
		}
		else {
			List<PgpPublicKey> extras = new ArrayList<PgpPublicKey>(secretRing.extraPubKeys.Size());
			bool found = false;
			for (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(secretRing.GetExtraPublicKeys(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpPublicKey>)null); it.HasNext(); ) {
				PgpPublicKey pk = (PgpPublicKey)it.Next();
				if (pk.KeyId == publicKey.KeyId) {
					extras.Add(publicKey);
					found = true;
				}
				else {
					extras.Add(pk);
				}
			}
			if (!found) {
				extras.Add(publicKey);
			}
			return new PgpSecretKeyRing(new ArrayList<PgpSecretKey>(secretRing.keys), extras);
		}
	}

	/*
	 * Return a copy of the passed in secret key ring, with the private keys (where present) associated with the master key and sub keys
	 * are encrypted using a new password and the passed in algorithm.
	 *
	 * @param ring            the PGPSecretKeyRing to be copied.
	 * @param oldKeyDecryptor the current decryptor based on the current password for key.
	 * @param newKeyEncryptor a new encryptor based on a new password for encrypting the secret key material.
	 * @return the updated key ring.
	 */
	public static PgpSecretKeyRing CopyWithNewPassword(PgpSecretKeyRing ring, PbeSecretKeyDecryptor oldKeyDecryptor, PbeSecretKeyEncryptor newKeyEncryptor) {
		List<PgpSecretKey> newKeys = new ArrayList<PgpSecretKey>(ring.keys.Size());
		for (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey> keys = Org.BouncyCastle.Sharpen.NetCollections.From(ring.GetSecretKeys(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpSecretKey>)null); keys.HasNext(); ) {
			PgpSecretKey key = (PgpSecretKey)keys.Next();
			if (key.IsPrivateKeyEmpty) {
				newKeys.Add(key);
			}
			else {
				newKeys.Add(PgpSecretKey.CopyWithNewPassword(key, oldKeyDecryptor, newKeyEncryptor));
			}
		}
		return new PgpSecretKeyRing(newKeys, ring.extraPubKeys);
	}

	/*
	 * Returns a new key ring with the secret key passed in either added or
	 * replacing an existing one with the same key ID.
	 *
	 * @param secRing the secret key ring to be modified.
	 * @param secKey  the secret key to be added.
	 * @return a new secret key ring.
	 */
	public static PgpSecretKeyRing InsertSecretKey(PgpSecretKeyRing secRing, PgpSecretKey secKey) {
		List<PgpSecretKey> keys = new ArrayList<PgpSecretKey>(secRing.keys);
		bool found = false;
		bool masterFound = false;
		for (int i = 0; i != keys.Size(); i++) {
			PgpSecretKey key = (PgpSecretKey)keys.Get(i);
			if (key.KeyId == secKey.KeyId) {
				found = true;
				keys.Set(i, secKey);
			}
			if (key.IsMasterKey) {
				masterFound = true;
			}
		}
		if (!found) {
			if (secKey.IsMasterKey) {
				if (masterFound) {
					throw new System.ArgumentException("cannot add a master key to a ring that already has one");
				}
				keys.Add(0, secKey);
			}
			else {
				keys.Add(secKey);
			}
		}
		return new PgpSecretKeyRing(keys, secRing.extraPubKeys);
	}

	/*
	 * Returns a new key ring with the secret key passed in removed from the
	 * key ring.
	 *
	 * @param secRing the secret key ring to be modified.
	 * @param secKey  the secret key to be removed.
	 * @return a new secret key ring, or null if secKey is not found.
	 */
	public static PgpSecretKeyRing RemoveSecretKey(PgpSecretKeyRing secRing, PgpSecretKey secKey) {
		int count = secRing.keys.Size();
		long keyID = secKey.KeyId;
		ArrayList<PgpSecretKey> result = new ArrayList<PgpSecretKey>(count);
		bool found = false;
		for (int i = 0; i < count; ++i) {
			PgpSecretKey key = (PgpSecretKey)secRing.keys.Get(i);
			if (key.KeyId == keyID) {
				found = true;
				continue;
			}
			result.Add(key);
		}
		if (!found) {
			return null;
		}
		return new PgpSecretKeyRing(result, secRing.extraPubKeys);
	}
}
