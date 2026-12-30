namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using ArmoredOutputStream = Org.BouncyCastle.Bcpg.ArmoredOutputStream;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using FingerprintUtilities = Org.BouncyCastle.Bcpg.FingerprintUtilities;
using IPgpContentVerifierBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifierBuilderProvider;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using IncorrectOpenPgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.IncorrectOpenPgpSignatureException;
using KeyExpirationTime = Org.BouncyCastle.Bcpg.Sig.KeyExpirationTime;
using KeyFlags = Org.BouncyCastle.Bcpg.Sig.KeyFlags;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using MalformedOpenPgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.MalformedOpenPgpSignatureException;
using MissingIssuerCertException = Org.BouncyCastle.Bcpg.OpenPgp.Api.Exception.MissingIssuerCertException;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpKeyRing;
using PgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpPublicKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyRing;
using PgpSecretKeyRing = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKeyRing;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureException;
using PgpSignatureList = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureList;
using PgpSignatureSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureSubpacketVector;
using PgpUserAttributeSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpUserAttributeSubpacketVector;
using PgpUtil = Org.BouncyCastle.Bcpg.OpenPgp.PgpUtil;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;
using PreferredAlgorithms = Org.BouncyCastle.Bcpg.Sig.PreferredAlgorithms;
using PrimaryUserId = Org.BouncyCastle.Bcpg.Sig.PrimaryUserId;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using UtcUtil = Org.BouncyCastle.Bcpg.OpenPgp.Api.Util.UtcUtil;

/*
 * OpenPGP certificates (TPKs - transferable public keys) are long-living structures that may change during
 * their lifetime. A key-holder may add new components like subkeys or identities, along with associated
 * binding self-signatures to the certificate and old components may expire / get revoked at some point.
 * Since any such changes may have an influence on whether a data signature is valid at a given time, or what subkey
 * should be used when generating an encrypted / signed message, an API is needed that provides a view on the
 * certificate that takes into consideration a relevant window in time.
 * <p>
 * Compared to a {@link PGPPublicKeyRing}, an {@link OpenPGPCertificate} has been evaluated at (or rather for)
 * a given evaluation time. It offers a clean API for accessing the key-holder's preferences at a specific
 * point in time and makes sure, that relevant self-signatures on certificate components are validated and verified.
 *
 * @see <a href="https://openpgp.dev/book/certificates.html#">OpenPGP for Application Developers - Chapter 4</a>
 * for background information on the terminology used in this class.
 */
public partial class OpenPgpCertificate {
	internal readonly OpenPgpImplementation implementation;

	internal readonly IOpenPgpPolicy policy;

	protected PgpKeyRing keyRing;

	private readonly OpenPgpCertificate.OpenPgpPrimaryKey primaryKey;

	private readonly Map<KeyIdentifier, OpenPgpCertificate.OpenPgpSubkey> subkeys;

	// Note: get() needs to be accessed with OpenPGPCertificateComponent.getPublicComponent() to ensure
	//  proper functionality with secret key components.
	private readonly Map<OpenPgpCertificate.OpenPgpCertificateComponent, OpenPgpCertificate.OpenPgpSignatureChains> componentSignatureChains;

	// the most signature chains of an issuing key that are combined with each signature it made on another key
	private const int MAX_ISSUER_CHAINS = 32;

	/*
	 * Instantiate an {@link OpenPGPCertificate} from a passed {@link PGPKeyRing} using the default
	 * {@link OpenPGPImplementation} and its {@link OpenPGPPolicy}.
	 *
	 * @param keyRing key ring
	 */
	public OpenPgpCertificate(PgpKeyRing keyRing) : this(keyRing, OpenPgpImplementation.GetInstance()) {
	}

	/*
	 * Instantiate an {@link OpenPGPCertificate} from a parsed {@link PGPKeyRing}
	 * using the provided {@link OpenPGPImplementation} and its {@link OpenPGPPolicy}.
	 *
	 * @param keyRing        public key ring
	 * @param implementation OpenPGP implementation
	 */
	public OpenPgpCertificate(PgpKeyRing keyRing, OpenPgpImplementation implementation) : this(keyRing, implementation, implementation.Policy()) {
	}

	/*
	 * Instantiate an {@link OpenPGPCertificate} from a parsed {@link PGPKeyRing}
	 * using the provided {@link OpenPGPImplementation} and provided {@link OpenPGPPolicy}.
	 *
	 * @param keyRing        public key ring
	 * @param implementation OpenPGP implementation
	 * @param policy         OpenPGP policy
	 */
	public OpenPgpCertificate(PgpKeyRing keyRing, OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
		this.keyRing = keyRing;
		this.subkeys = new LinkedHashMap<KeyIdentifier, OpenPgpCertificate.OpenPgpSubkey>();
		this.componentSignatureChains = new LinkedHashMap<OpenPgpCertificate.OpenPgpCertificateComponent, OpenPgpCertificate.OpenPgpSignatureChains>();
		Iterator<PgpPublicKey> rawKeys = Org.BouncyCastle.Sharpen.NetCollections.From(keyRing.GetPublicKeys(), (Iterator<PgpPublicKey>)null);
		PgpPublicKey rawPrimaryKey = rawKeys.Next();
		this.primaryKey = new OpenPgpCertificate.OpenPgpPrimaryKey(rawPrimaryKey, this);
		ProcessPrimaryKey(primaryKey);
		while (rawKeys.HasNext()) {
			PgpPublicKey rawSubkey = rawKeys.Next();
			OpenPgpCertificate.OpenPgpSubkey subkey = new OpenPgpCertificate.OpenPgpSubkey(rawSubkey, this);
			subkeys.Put(rawSubkey.GetKeyIdentifier(), subkey);
			ProcessSubkey(subkey);
		}
	}

	/*
	 * Return true, if this object is an {@link OpenPGPKey}, false otherwise.
	 *
	 * @return true if this is a secret key
	 */
	public virtual bool IsSecretKey() {
		return false;
	}

	/*
	 * Return a {@link List} of all {@link OpenPGPUserId OpenPGPUserIds} on the certificate, regardless of their
	 * validity.
	 *
	 * @return all user ids
	 */
	public virtual List<OpenPgpCertificate.OpenPgpUserId> GetAllUserIds() {
		return GetPrimaryKey().GetUserIDs();
	}

	/*
	 * Return a {@link List} of all valid {@link OpenPGPUserId OpenPGPUserIds} on the certificate.
	 *
	 * @return valid user ids
	 */
	public virtual List<OpenPgpCertificate.OpenPgpUserId> GetValidUserIds() {
		return GetValidUserIds(new Date());
	}

	/*
	 * Return a {@link List} containing all {@link OpenPGPUserId OpenPGPUserIds} that are valid at the given
	 * evaluation time.
	 *
	 * @param evaluationTime reference time
	 * @return user ids that are valid at the given evaluation time
	 */
	public virtual List<OpenPgpCertificate.OpenPgpUserId> GetValidUserIds(Date evaluationTime) {
		return GetPrimaryKey().GetValidUserIDs(evaluationTime);
	}

	/*
	 * Get a {@link Map} of all public {@link OpenPGPComponentKey component keys} keyed by their {@link KeyIdentifier}.
	 *
	 * @return all public keys
	 */
	public virtual Map<KeyIdentifier, OpenPgpCertificate.OpenPgpComponentKey> GetPublicKeys() {
		Map<KeyIdentifier, OpenPgpCertificate.OpenPgpComponentKey> keys = new LinkedHashMap<KeyIdentifier, OpenPgpCertificate.OpenPgpComponentKey>();
		keys.Put(primaryKey.GetKeyIdentifier(), primaryKey);
		keys.PutAll(subkeys);
		return keys;
	}

	/*
	 * Return the primary key of the certificate.
	 *
	 * @return primary key
	 */
	public virtual OpenPgpCertificate.OpenPgpPrimaryKey GetPrimaryKey() {
		return primaryKey;
	}

	/*
	 * Return a {@link Map} containing the subkeys of this certificate, keyed by their {@link KeyIdentifier}.
	 * Note: This map does NOT contain the primary key ({@link #getPrimaryKey()}).
	 *
	 * @return subkeys
	 */
	public virtual Map<KeyIdentifier, OpenPgpCertificate.OpenPgpSubkey> GetSubkeys() {
		return new LinkedHashMap<KeyIdentifier, OpenPgpCertificate.OpenPgpSubkey>(subkeys);
	}

	internal sealed class IKeyFilter_1 : OpenPgpCertificate.IKeyFilter {
		internal IKeyFilter_1(OpenPgpCertificate outer_, int[] val_keyFlags) {
			this.outer_ = outer_;
			this.val_keyFlags = val_keyFlags;
		}

		public bool Test(OpenPgpCertificate.OpenPgpComponentKey key, Date time) {
			return key.HasKeyFlags(time, val_keyFlags);
		}

		internal readonly int[] val_keyFlags;

		internal readonly OpenPgpCertificate outer_;
	}

	/*
	 * Return a {@link List} containing all {@link OpenPGPComponentKey component keys} that carry any of the
	 * given key flags at evaluation time.
	 * <b>
	 * Note: To get all component keys that have EITHER {@link KeyFlags#ENCRYPT_COMMS} OR {@link KeyFlags#ENCRYPT_STORAGE},
	 * call this method like this:
	 * <pre>
	 * keys = getComponentKeysWithFlag(date, KeyFlags.ENCRYPT_COMMS, KeyFlags.ENCRYPT_STORAGE);
	 * </pre>
	 * If you instead want to access all keys, that have BOTH flags, you need to <pre>|</pre> both flags:
	 * <pre>
	 * keys = getComponentKeysWithFlag(date, KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE);
	 * </pre>
	 *
	 * @param evaluationTime reference time
	 * @param keyFlags       key flags
	 * @return list of keys that carry any of the given key flags at evaluation time
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetComponentKeysWithFlag(Date evaluationTime, params int[] keyFlags) {
		return FilterKeys(evaluationTime, new IKeyFilter_1(this, keyFlags));
	}

	/*
	 * Return a {@link List} containing all {@link OpenPGPCertificateComponent components} of the certificate.
	 * Components are primary key, subkeys and identities (user-ids, user attributes).
	 *
	 * @return list of components
	 */
	public virtual List<OpenPgpCertificate.OpenPgpCertificateComponent> GetComponents() {
		return new ArrayList<OpenPgpCertificate.OpenPgpCertificateComponent>(componentSignatureChains.KeySet());
	}

	/*
	 * Return all {@link OpenPGPComponentKey OpenPGPComponentKeys} in the certificate.
	 * The return value is a {@link List} containing the {@link OpenPGPPrimaryKey} and all
	 * {@link OpenPGPSubkey OpenPGPSubkeys}.
	 *
	 * @return list of all component keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetKeys() {
		List<OpenPgpCertificate.OpenPgpComponentKey> keys = new ArrayList<OpenPgpCertificate.OpenPgpComponentKey>();
		keys.Add(primaryKey);
		keys.AddAll(subkeys.Values());
		return keys;
	}

	/*
	 * Return a {@link List} of all {@link OpenPGPComponentKey component keys} that are valid right now.
	 *
	 * @return all valid keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetValidKeys() {
		return GetValidKeys(new Date());
	}

	internal sealed class IKeyFilter_2 : OpenPgpCertificate.IKeyFilter {
		internal IKeyFilter_2(OpenPgpCertificate outer_) {
			this.outer_ = outer_;
		}

		public bool Test(OpenPgpCertificate.OpenPgpComponentKey key, Date time) {
			return true;
		}

		internal readonly OpenPgpCertificate outer_;
	}

	/*
	 * Return a {@link List} of all {@link OpenPGPComponentKey component keys} that are valid at the given
	 * evaluation time.
	 *
	 * @param evaluationTime reference time
	 * @return all keys that are valid at evaluation time
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetValidKeys(Date evaluationTime) {
		return FilterKeys(evaluationTime, new IKeyFilter_2(this));
	}

	/*
	 * Return the {@link OpenPGPComponentKey} identified by the passed in {@link KeyIdentifier}.
	 *
	 * @param identifier key identifier
	 * @return component key
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentKey GetKey(KeyIdentifier identifier) {
		if (identifier.MatchesExplicit(GetPrimaryKey().GetPGPPublicKey().GetKeyIdentifier())) {
			return primaryKey;
		}
		return subkeys.Get(identifier);
	}

	/*
	 * Return the {@link OpenPGPComponentKey} that likely issued the passed in {@link PGPSignature}.
	 *
	 * @param signature signature
	 * @return issuer (sub-)key
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentKey GetSigningKeyFor(PgpSignature signature) {
		List<KeyIdentifier> keyIdentifiers = signature.GetKeyIdentifiers();
		// Subkey binding signatures do not require issuer
		int type = signature.SignatureType;
		if (type == PgpSignature.SubkeyBinding || type == PgpSignature.SubkeyRevocation) {
			return primaryKey;
		}
		// issuer is primary key
		if (KeyIdentifier.Matches(keyIdentifiers, GetPrimaryKey().GetKeyIdentifier(), true)) {
			return primaryKey;
		}
		for (Iterator<KeyIdentifier> it = subkeys.KeySet().Iterator(); it.HasNext(); ) {
			KeyIdentifier subkeyIdentifier = it.Next();
			if (KeyIdentifier.Matches(keyIdentifiers, subkeyIdentifier, true)) {
				return subkeys.Get(subkeyIdentifier);
			}
		}
		return null;
		// external issuer
	}

	/*
	 * Return the {@link PGPKeyRing} that this certificate is based on.
	 *
	 * @return underlying key ring
	 */
	public virtual PgpKeyRing GetPGPKeyRing() {
		return keyRing;
	}

	/*
	 * Return the underlying {@link PGPPublicKeyRing}.
	 *
	 * @return public keys
	 */
	public virtual PgpPublicKeyRing GetPGPPublicKeyRing() {
		if (keyRing is PgpPublicKeyRing) {
			return (PgpPublicKeyRing)keyRing;
		}
		List<PgpPublicKey> list = new ArrayList<PgpPublicKey>();
		for (Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(keyRing.GetPublicKeys(), (Iterator<PgpPublicKey>)null); it.HasNext(); ) {
			list.Add(it.Next());
		}
		return new PgpPublicKeyRing(list);
	}

	/*
	 * Return the {@link KeyIdentifier} of the certificates primary key.
	 *
	 * @return primary key identifier
	 */
	public virtual KeyIdentifier GetKeyIdentifier() {
		return primaryKey.GetKeyIdentifier();
	}

	/*
	 * Return a list of ALL (sub-)key's identifiers, including those of expired / revoked / unbound keys.
	 *
	 * @return all keys identifiers
	 */
	public virtual List<KeyIdentifier> GetAllKeyIdentifiers() {
		List<KeyIdentifier> identifiers = new ArrayList<KeyIdentifier>();
		for (Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(keyRing.GetPublicKeys(), (Iterator<PgpPublicKey>)null); it.HasNext(); ) {
			PgpPublicKey key = it.Next();
			identifiers.Add(key.GetKeyIdentifier());
		}
		return identifiers;
	}

	/*
	 * Return the current self-certification signature.
	 * This is either a DirectKey signature on the primary key, or the latest self-certification on
	 * a {@link OpenPGPUserId}.
	 *
	 * @return latest certification signature
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentSignature GetCertification() {
		return GetCertification(new Date());
	}

	/*
	 * Return the most recent self-certification signature at evaluation time.
	 * This is either a DirectKey signature on the primary key, or the (at evaluation time) latest
	 * self-certification on an {@link OpenPGPUserId}.
	 *
	 * @param evaluationTime reference time
	 * @return latest certification signature
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentSignature GetCertification(Date evaluationTime) {
		return primaryKey.GetCertification(evaluationTime);
	}

	/*
	 * Return the most recent revocation signature on the certificate.
	 * This is either a KeyRevocation signature on the primary key, or the latest certification revocation
	 * signature on an {@link OpenPGPUserId}.
	 *
	 * @return latest certification revocation
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation() {
		return GetRevocation(new Date());
	}

	/*
	 * Return the (at evaluation time) most recent revocation signature on the certificate.
	 * This is either a KeyRevocation signature on the primary key, or the latest certification revocation
	 * signature on an {@link OpenPGPUserId}.
	 *
	 * @param evaluationTime reference time
	 * @return latest certification revocation
	 */
	public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation(Date evaluationTime) {
		return primaryKey.GetRevocation(evaluationTime);
	}

	/*
	 * Return the last time, the key was modified (before right now).
	 * A modification is the addition of a new subkey, or key signature.
	 *
	 * @return last modification time
	 */
	public virtual Date GetLastModificationDate() {
		return GetLastModificationDateAt(new Date());
	}

	/*
	 * Return the last time, the key was modified before or at the given evaluation time.
	 *
	 * @param evaluationTime evaluation time
	 * @return last modification time before or at evaluation time
	 */
	public virtual Date GetLastModificationDateAt(Date evaluationTime) {
		Date latestModification = null;
		// Signature creation times
		for (Iterator<OpenPgpCertificate.OpenPgpCertificateComponent> it = GetComponents().Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpSignatureChains componentChains = GetAllSignatureChainsFor(it.Next());
			componentChains = componentChains.GetChainsAt(evaluationTime);
			for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it2 = componentChains.Iterator(); it2.HasNext(); ) {
				for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it3 = it2.Next().Iterator(); it3.HasNext(); ) {
					OpenPgpCertificate.OpenPgpSignatureChain.Link link = it3.Next();
					if (latestModification == null || link.Since().After(latestModification)) {
						latestModification = link.Since();
					}
				}
			}
		}
		if (latestModification != null) {
			return latestModification;
		}
		// Key creation times
		for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = GetKeys().Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpComponentKey key = it.Next();
			if (key.GetCreationTime().After(evaluationTime)) {
				continue;
			}
			if (latestModification == null || key.GetCreationTime().After(latestModification)) {
				latestModification = key.GetCreationTime();
			}
		}
		return latestModification;
	}

	/*
	 * Join two copies of the same {@link OpenPGPCertificate}, merging its {@link OpenPGPCertificateComponent components}
	 * into a single instance.
	 * The ASCII armored {@link String} might contain more than one {@link OpenPGPCertificate}.
	 * Items that are not a copy of the base certificate are silently ignored.
	 *
	 * @param certificate base certificate
	 * @param armored     ASCII armored {@link String} containing one or more copies of the same certificate,
	 *                    possibly containing a different set of components
	 * @return merged certificate
	 * @throws IOException  if the armored data cannot be processed
	 * @throws PGPException if a protocol level error occurs
	 */
	public static OpenPgpCertificate Join(OpenPgpCertificate certificate, string armored) {
		ByteArrayInputStream bIn = new ByteArrayInputStream(armored.GetBytes());
		InputStream decoderStream = PgpUtil.GetDecoderStream(bIn);
		BcpgInputStream wrapper = BcpgInputStream.Wrap(decoderStream);
		PgpObjectFactory objFac = certificate.implementation.PgpObjectFactory(wrapper);
		object next;
		while ((next = objFac.NextObject()) != null) {
			if (next is PgpPublicKeyRing) {
				PgpPublicKeyRing publicKeys = (PgpPublicKeyRing)next;
				OpenPgpCertificate otherCert = new OpenPgpCertificate(publicKeys, certificate.implementation);
				try {
					return Join(certificate, otherCert);
				}
				catch (System.ArgumentException e) {
					// skip over wrong certificate
				}
			}
			else if (next is PgpSecretKeyRing) {
				throw new System.ArgumentException("Joining with a secret key is not supported.");
			}
			else if (next is PgpSignatureList) {
				// parse and join delegations / revocations
				// those are signatures of type DIRECT_KEY or KEY_REVOCATION issued either by the primary key itself
				// (self-signatures) or by a 3rd party (delegations / delegation revocations)
				PgpSignatureList signatures = (PgpSignatureList)next;
				PgpPublicKeyRing publicKeys = certificate.GetPGPPublicKeyRing();
				PgpPublicKey primaryKey = publicKeys.GetPublicKey();
				for (Iterator<PgpSignature> it = signatures.Iterator(); it.HasNext(); ) {
					primaryKey = PgpPublicKey.AddCertification(primaryKey, it.Next());
				}
				publicKeys = PgpPublicKeyRing.InsertPublicKey(publicKeys, primaryKey);
				return new OpenPgpCertificate(publicKeys, certificate.implementation);
			}
		}
		return null;
	}

	/*
	 * Join two copies of the same {@link OpenPGPCertificate}, merging its {@link OpenPGPCertificateComponent components}
	 * into a single instance.
	 *
	 * @param certificate base certificate
	 * @param other       copy of the same certificate, potentially carrying a different set of components
	 * @return merged certificate
	 * @throws PGPException if a protocol level error occurs
	 */
	public static OpenPgpCertificate Join(OpenPgpCertificate certificate, OpenPgpCertificate other) {
		PgpPublicKeyRing joined = PgpPublicKeyRing.Join(certificate.GetPGPPublicKeyRing(), other.GetPGPPublicKeyRing());
		return new OpenPgpCertificate(joined, certificate.implementation);
	}

	/*
	 * Return the primary keys fingerprint in binary format.
	 *
	 * @return primary key fingerprint
	 */
	public virtual byte[] GetFingerprint() {
		return primaryKey.GetPGPPublicKey().GetFingerprint();
	}

	/*
	 * Return the primary keys fingerprint as a pretty-printed {@link String}.
	 *
	 * @return pretty-printed primary key fingerprint
	 */
	public virtual string GetPrettyFingerprint() {
		return FingerprintUtilities.PrettifyFingerprint(GetFingerprint());
	}

	/*
	 * Return an ASCII armored {@link String} containing the certificate.
	 *
	 * @return armored certificate
	 * @throws IOException if the cert cannot be encoded
	 */
	public virtual string ToAsciiArmoredString() {
		return ToAsciiArmoredString(PacketFormat.Roundtrip);
	}

	/*
	 * Return an ASCII armored {@link String} containing the certificate.
	 *
	 * @param packetFormat packet length encoding format
	 * @return armored certificate
	 * @throws IOException if the cert cannot be encoded
	 */
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat) {
		ArmoredOutputStream.Builder armorBuilder = ArmoredOutputStream.DoBuilder().ClearHeaders();
		// Add fingerprint comment
		armorBuilder.AddSplitMultilineComment(GetPrettyFingerprint());
		// Add user-id comments
		for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = GetPrimaryKey().GetUserIDs().Iterator(); it.HasNext(); ) {
			armorBuilder.AddEllipsizedComment(it.Next().GetUserId());
		}
		return ToAsciiArmoredString(packetFormat, armorBuilder);
	}

	/*
	 * Return an ASCII armored {@link String} containing the certificate.
	 * The {@link ArmoredOutputStream.Builder} can be used to customize the ASCII armor (headers, CRC etc.).
	 *
	 * @param packetFormat packet length encoding format
	 * @param armorBuilder builder for the ASCII armored output stream
	 * @return armored certificate
	 * @throws IOException if the cert cannot be encoded
	 */
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat, ArmoredOutputStream.Builder armorBuilder) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		ArmoredOutputStream aOut = armorBuilder.Build(bOut);
		aOut.Write(GetEncoded(packetFormat));
		aOut.Close();
		return bOut.ToString();
	}

	/*
	 * Return a byte array containing the binary representation of the certificate.
	 *
	 * @return binary encoded certificate
	 * @throws IOException if the certificate cannot be encoded
	 */
	public virtual byte[] GetEncoded() {
		return GetEncoded(PacketFormat.Roundtrip);
	}

	/*
	 * Return a byte array containing the binary representation of the certificate, encoded using the
	 * given packet length encoding format.
	 *
	 * @param format packet length encoding format
	 * @return binary encoded certificate
	 * @throws IOException if the certificate cannot be encoded
	 */
	public virtual byte[] GetEncoded(PacketFormat format) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, format);
		// Make sure we export a TPK
		List<PgpPublicKey> list = new ArrayList<PgpPublicKey>();
		for (Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(GetPGPKeyRing().GetPublicKeys(), (Iterator<PgpPublicKey>)null); it.HasNext(); ) {
			list.Add(it.Next());
		}
		PgpPublicKeyRing publicKeys = new PgpPublicKeyRing(list);
		publicKeys.Encode(pOut, true);
		pOut.Close();
		return bOut.ToByteArray();
	}

	private OpenPgpCertificate.OpenPgpSignatureChain GetSignatureChainFor(OpenPgpCertificate.OpenPgpCertificateComponent component, OpenPgpCertificate.OpenPgpComponentKey origin, Date evaluationDate) {
		// Check if there are signatures at all for the component
		OpenPgpCertificate.OpenPgpSignatureChains chainsForComponent = GetAllSignatureChainsFor(component).FromOrigin(origin);
		bool isPrimaryKey = (object)component.GetPublicComponent() == (object)GetPrimaryKey();
		if (isPrimaryKey && chainsForComponent.GetCertificationAt(evaluationDate) == null) {
			// If cert has no direct-key signatures, consider primary UID bindings instead.
			// A version 6 key never reaches this fallback: isBoundBy() refuses the certificate
			// outright unless a valid Direct Key signature is present (RFC 9580, section 5.2.3.10).
			OpenPgpCertificate.OpenPgpUserId primaryUserId = GetPrimaryUserId(evaluationDate);
			if (primaryUserId != null) {
				chainsForComponent.AddAll(GetAllSignatureChainsFor(primaryUserId).FromOrigin(origin));
			}
		}
		if (chainsForComponent == null) {
			return null;
		}
		// Return chain that currently takes precedence
		return chainsForComponent.GetChainAt(evaluationDate);
	}

	private OpenPgpCertificate.OpenPgpSignatureChains GetSelfSignatureChainsFor(OpenPgpCertificate.OpenPgpCertificateComponent component) {
		return GetAllSignatureChainsFor(component).FromOrigin(GetPrimaryKey());
	}

	/*
	 * Return all {@link OpenPGPSignatureChain OpenPGPSignatureChains} binding the given
	 * {@link OpenPGPCertificateComponent}.
	 *
	 * @param component certificate component
	 * @return all chains of the component
	 */
	private OpenPgpCertificate.OpenPgpSignatureChains GetAllSignatureChainsFor(OpenPgpCertificate.OpenPgpCertificateComponent component) {
		OpenPgpCertificate.OpenPgpSignatureChains chains = new OpenPgpCertificate.OpenPgpSignatureChains(component.GetPublicComponent());
		chains.AddAll(componentSignatureChains.Get(component.GetPublicComponent()));
		return chains;
	}

	/*
	 * Process the given {@link OpenPGPPrimaryKey}, parsing all its signatures and identities.
	 *
	 * @param primaryKey primary key
	 */
	private void ProcessPrimaryKey(OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) {
		OpenPgpCertificate.OpenPgpSignatureChains keySignatureChains = new OpenPgpCertificate.OpenPgpSignatureChains(primaryKey);
		List<OpenPgpCertificate.OpenPgpComponentSignature> keySignatures = primaryKey.GetKeySignatures();
		// Key Signatures
		AddSignaturesToChains(keySignatures, keySignatureChains);
		componentSignatureChains.Put(primaryKey, keySignatureChains.RemoveBrokenSelfSigs(implementation.PgpContentVerifierBuilderProvider(), policy));
		// Identities
		for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = primaryKey.identityComponents.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpIdentityComponent identity = it.Next();
			OpenPgpCertificate.OpenPgpSignatureChains identityChains = new OpenPgpCertificate.OpenPgpSignatureChains(identity);
			List<OpenPgpCertificate.OpenPgpComponentSignature> bindings;
			if (identity is OpenPgpCertificate.OpenPgpUserId) {
				bindings = primaryKey.GetUserIdSignatures((OpenPgpCertificate.OpenPgpUserId)identity);
			}
			else {
				bindings = primaryKey.GetUserAttributeSignatures((OpenPgpCertificate.OpenPgpUserAttribute)identity);
			}
			AddSignaturesToChains(bindings, identityChains);
			componentSignatureChains.Put(identity, identityChains.RemoveBrokenSelfSigs(implementation.PgpContentVerifierBuilderProvider(), policy));
		}
	}

	/*
	 * Process the given {@link OpenPGPSubkey}, parsing all its binding signatures.
	 *
	 * @param subkey subkey
	 */
	private void ProcessSubkey(OpenPgpCertificate.OpenPgpSubkey subkey) {
		List<OpenPgpCertificate.OpenPgpComponentSignature> bindingSignatures = subkey.GetKeySignatures();
		OpenPgpCertificate.OpenPgpSignatureChains subkeyChains = new OpenPgpCertificate.OpenPgpSignatureChains(subkey);
		for (Iterator<OpenPgpCertificate.OpenPgpComponentSignature> it = bindingSignatures.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpComponentSignature sig = it.Next();
			OpenPgpCertificate.OpenPgpComponentKey issuer = subkey.GetCertificate().GetSigningKeyFor(sig.GetSignature());
			if (issuer == null) {
				continue;
				// external key
			}
			List<OpenPgpCertificate.OpenPgpSignatureChain> issuerChains = GetIssuerChainsFor(issuer);
			if (!issuerChains.IsEmpty()) {
				for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it2 = issuerChains.Iterator(); it2.HasNext(); ) {
					subkeyChains.Add(it2.Next().Plus(sig));
				}
			}
			else {
				subkeyChains.Add(new OpenPgpCertificate.OpenPgpSignatureChain(OpenPgpCertificate.OpenPgpSignatureChain.Link.Create(sig)));
			}
		}
		this.componentSignatureChains.Put(subkey, subkeyChains.RemoveBrokenSelfSigs(implementation.PgpContentVerifierBuilderProvider(), policy));
	}

	/*
	 * Return the signature chains of the issuer which a signature it made on another key is combined with.
	 * <p>
	 * Every chain of the issuer is a prefix of a chain of the key it signed, so the number of chains is the
	 * product of the two signature counts. No more than {@link #MAX_ISSUER_CHAINS} of the issuer's chains are
	 * used: those which take precedence (hard revocations, then the most recent) and the oldest one, so that
	 * the key stays bound for a time before the most recent chains were made.
	 *
	 * @param issuer issuing key
	 * @return the issuer's chains, in order of precedence
	 */
	private List<OpenPgpCertificate.OpenPgpSignatureChain> GetIssuerChainsFor(OpenPgpCertificate.OpenPgpComponentKey issuer) {
		List<OpenPgpCertificate.OpenPgpSignatureChain> issuerChains = new ArrayList<OpenPgpCertificate.OpenPgpSignatureChain>();
		OpenPgpCertificate.OpenPgpSignatureChains allChains = componentSignatureChains.Get(issuer.GetPublicComponent());
		if (allChains == null || allChains.chains.IsEmpty()) {
			return issuerChains;
		}
		bool limited = allChains.chains.Size() > MAX_ISSUER_CHAINS;
		int limit = limited ? MAX_ISSUER_CHAINS - 1 : MAX_ISSUER_CHAINS;
		for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = allChains.chains.Iterator(); issuerChains.Size() < limit && it.HasNext(); ) {
			issuerChains.Add(it.Next());
		}
		if (limited) {
			issuerChains.Add(allChains.chains.Last());
		}
		return issuerChains;
	}

	/*
	 * Return true, if the passed in component is - at evaluation time - properly bound to the certificate.
	 *
	 * @param component      OpenPGP certificate component
	 * @param evaluationTime evaluation time
	 * @return true if component is bound at evaluation time, false otherwise
	 */
	private bool IsBound(OpenPgpCertificate.OpenPgpCertificateComponent component, Date evaluationTime) {
		return IsBoundBy(component, GetPrimaryKey(), evaluationTime);
	}

	/*
	 * Return true, if the passed in component is - at evaluation time - properly bound to the certificate with
	 * a signature chain originating at the passed in root component.
	 *
	 * @param component      OpenPGP certificate component
	 * @param root           root certificate component
	 * @param evaluationTime evaluation time
	 * @return true if component is bound at evaluation time, originating at root, false otherwise
	 */
	private bool IsBoundBy(OpenPgpCertificate.OpenPgpCertificateComponent component, OpenPgpCertificate.OpenPgpComponentKey root, Date evaluationTime) {
		// RFC 9580, section 5.2.3.10: "An implementation MUST ensure that a valid Direct Key signature is
		// present before using a version 6 key. This prevents certain attacks where an adversary strips a
		// self-signature specifying a Key Expiration Time or certain preferences."
		// The certificate grammar says the same structurally: the Direct Key signature is mandatory in the
		// version 6 structure of section 10.1.1 and optional in the version 4 one of section 10.1.3.
		// A version 6 certificate carries the key expiration, the features and the algorithm preferences on
		// the Direct Key signature rather than on a User ID self-signature, so treating a User ID binding as
		// a substitute - which is correct for a version 4 key, where that information legitimately lives on
		// the User ID self-signature - would let that single packet be stripped from a published certificate
		// without the loss of what it carried being noticed.
		if (RequiresDirectKeySignature() && !HasValidDirectKeySignature(evaluationTime)) {
			return false;
		}
		if (IsExpired(component, evaluationTime)) {
			return false;
		}
		// An expired primary key can no longer certify, so a longer-lived subkey it bound is not usable either.
		OpenPgpCertificate.OpenPgpComponentKey primaryKey = GetPrimaryKey();
		if ((object)component.GetPublicComponent() != (object)primaryKey && IsExpired(primaryKey, evaluationTime)) {
			return false;
		}
		try {
			OpenPgpCertificate.OpenPgpSignatureChain chain = GetSignatureChainFor(component, root, evaluationTime);
			if (chain == null) {
				// Component is not bound at all
				return false;
			}
			// Chain needs to be valid (signatures correct)
			if (chain.IsValid(implementation.PgpContentVerifierBuilderProvider(), policy)) {
				// Chain needs to not contain a revocation signature, otherwise the component is considered revoked
				return !chain.IsRevocation();
			}
			// Signature is not correct
			return false;
		}
		catch (PgpException e) {
			// Signature verification failed (signature broken?)
			return false;
		}
	}

	/*
	 * Return true, if the {@link KeyExpirationTime} which - at evaluation time - applies to the key of the
	 * given component has passed.
	 * <p>
	 * RFC 9580, section 5.2.3.13 counts the validity period from the creation time of the key the carrying
	 * self-signature is made on: the primary key for a direct-key or certification self-signature, the subkey
	 * for a Subkey Binding signature. A subkey therefore never inherits the primary key's validity period -
	 * re-basing it on the subkey's own creation time would move the expiration date - and
	 * {@link OpenPGPCertificateComponent#getApplyingSubpacket(Date, int)} accordingly does not let a
	 * {@link KeyExpirationTime} shadow down onto a subkey. The primary key's expiration is instead applied to
	 * the whole certificate by {@link #isBoundBy(OpenPGPCertificateComponent, OpenPGPComponentKey, Date)},
	 * which is also what GnuPG and Sequoia do: an expired primary key can no longer certify, so the subkeys it
	 * bound cease to be usable with it.
	 *
	 * @param component      certificate component
	 * @param evaluationTime evaluation time
	 * @return true if the component's key is expired at evaluation time
	 */
	private bool IsExpired(OpenPgpCertificate.OpenPgpCertificateComponent component, Date evaluationTime) {
		OpenPgpSignature.OpenPgpSignatureSubpacket keyExpiration = component.GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.KEY_EXPIRE_TIME);
		if (keyExpiration == null) {
			return false;
		}
		KeyExpirationTime kexp = (KeyExpirationTime)keyExpiration.GetSubpacket();
		if (kexp.Time == 0) {
			// Key does not expire.
			return false;
		}
		OpenPgpCertificate.OpenPgpComponentKey key = component.GetKeyComponent();
		return (new Date(1000 * kexp.Time + key.GetCreationTime().GetTime())).Before(evaluationTime);
	}

	/*
	 * Return true, if RFC 9580 requires the primary key of this certificate to carry a valid Direct Key
	 * self-signature before any of its components may be used (section 5.2.3.10). This is the case for
	 * version 6 keys.
	 *
	 * @return true if a Direct Key self-signature is mandatory for this certificate
	 */
	private bool RequiresDirectKeySignature() {
		return GetPrimaryKey().GetVersion() == PublicKeyPacket.Version6;
	}

	/*
	 * Return true, if the primary key carries a Direct Key self-signature which is - at evaluation time -
	 * both effective and cryptographically valid.
	 * A Direct Key revocation does not satisfy this, since it is not a certification.
	 *
	 * @param evaluationTime evaluation time
	 * @return true if a valid Direct Key self-signature is present at evaluation time
	 */
	private bool HasValidDirectKeySignature(Date evaluationTime) {
		OpenPgpCertificate.OpenPgpSignatureChain directKeyChain = GetSelfSignatureChainsFor(GetPrimaryKey()).GetCertificationAt(evaluationTime);
		if (directKeyChain == null) {
			return false;
		}
		try {
			return directKeyChain.IsValid(implementation.PgpContentVerifierBuilderProvider(), policy);
		}
		catch (PgpException e) {
			// Signature verification failed (signature broken?)
			return false;
		}
	}

	/*
	 * Return a {@link List} containing all currently marked, valid encryption keys.
	 *
	 * @return encryption keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetEncryptionKeys() {
		return GetEncryptionKeys(new Date());
	}

	/*
	 * Return a list of all keys that are - at evaluation time - valid encryption keys.
	 *
	 * @param evaluationTime evaluation time
	 * @return encryption keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetEncryptionKeys(Date evaluationTime) {
		return GetEncryptionKeys(evaluationTime, KeyFlags.EncryptComms, KeyFlags.EncryptStorage);
	}

	internal sealed class IKeyFilter_3 : OpenPgpCertificate.IKeyFilter {
		internal IKeyFilter_3(OpenPgpCertificate outer_, int[] val_keyFlags) {
			this.outer_ = outer_;
			this.val_keyFlags = val_keyFlags;
		}

		public bool Test(OpenPgpCertificate.OpenPgpComponentKey key, Date time) {
			return key.IsEncryptionKey(time, val_keyFlags);
		}

		internal readonly int[] val_keyFlags;

		internal readonly OpenPgpCertificate outer_;
	}

	/*
	 * Return a list of all keys that are - at evaluation time - valid encryption keys and carry any of the given
	 * key flags.
	 * <b>
	 * Note: To get all keys that have EITHER flag A or B, call <pre>getEncryptionKeys(evalTime, A, B)</pre>.
	 * To instead get all keys that have BOTH flags A AND B, call <pre>getEncryptionKeys(evalTime, A | B)</pre>.
	 *
	 * @param evaluationTime evaluation time
	 * @param keyFlags       key flags
	 * @return keys with the given flags
	 * @see KeyFlags
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetEncryptionKeys(Date evaluationTime, params int[] keyFlags) {
		return FilterKeys(evaluationTime, new IKeyFilter_3(this, keyFlags));
	}

	/*
	 * Return a {@link List} containing all currently valid marked signing keys.
	 *
	 * @return list of signing keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetSigningKeys() {
		return GetSigningKeys(new Date());
	}

	internal sealed class IKeyFilter_4 : OpenPgpCertificate.IKeyFilter {
		internal IKeyFilter_4(OpenPgpCertificate outer_) {
			this.outer_ = outer_;
		}

		public bool Test(OpenPgpCertificate.OpenPgpComponentKey key, Date time) {
			return key.IsSigningKey(time);
		}

		internal readonly OpenPgpCertificate outer_;
	}

	/*
	 * Return a list of all keys that - at evaluation time - are validly marked as signing keys.
	 *
	 * @param evaluationTime evaluation time
	 * @return list of signing keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetSigningKeys(Date evaluationTime) {
		return FilterKeys(evaluationTime, new IKeyFilter_4(this));
	}

	/*
	 * Return a {@link List} containing all currently valid marked certification keys.
	 *
	 * @return list of certification keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetCertificationKeys() {
		return GetCertificationKeys(new Date());
	}

	internal sealed class IKeyFilter_5 : OpenPgpCertificate.IKeyFilter {
		internal IKeyFilter_5(OpenPgpCertificate outer_) {
			this.outer_ = outer_;
		}

		public bool Test(OpenPgpCertificate.OpenPgpComponentKey key, Date time) {
			return key.IsCertificationKey(time);
		}

		internal readonly OpenPgpCertificate outer_;
	}

	/*
	 * Return a list of all keys that - at evaluation time - are validly marked as certification keys.
	 *
	 * @param evaluationTime evaluation time
	 * @return list of certification keys
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetCertificationKeys(Date evaluationTime) {
		return FilterKeys(evaluationTime, new IKeyFilter_5(this));
	}

	internal sealed class Comparator_6 : Comparator<OpenPgpCertificate.OpenPgpSignatureChain> {
		internal Comparator_6(OpenPgpCertificate outer_) {
			this.outer_ = outer_;
		}

		public int Compare(OpenPgpCertificate.OpenPgpSignatureChain o1, OpenPgpCertificate.OpenPgpSignatureChain o2) {
			// Reverse comparison for descending order (mimics .reversed())
			return o2.GetSince().CompareTo(o1.GetSince());
		}

		internal readonly OpenPgpCertificate outer_;
	}

	/*
	 * Return {@link OpenPGPSignatureChains} that contain preference information.
	 *
	 * @return signature chain containing certificate-wide preferences (typically DK signature)
	 */
	private OpenPgpCertificate.OpenPgpSignatureChain GetPreferenceSignature(Date evaluationTime) {
		OpenPgpCertificate.OpenPgpSignatureChain directKeyBinding = GetPrimaryKey().GetSelfSignatureChains().KeySignatures().GetCertificationAt(evaluationTime);
		if (directKeyBinding != null) {
			return directKeyBinding;
		}
		List<OpenPgpCertificate.OpenPgpSignatureChain> uidBindings = new ArrayList<OpenPgpCertificate.OpenPgpSignatureChain>();
		for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = GetPrimaryKey().GetUserIDs().Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpSignatureChain uidBinding = GetSelfSignatureChainsFor(it.Next()).GetCertificationAt(evaluationTime);
			if (uidBinding != null) {
				uidBindings.Add(uidBinding);
			}
		}
		//uidBindings.sort(Comparator.comparing(OpenPGPSignatureChain::getSince).reversed());
		uidBindings.Sort(new Comparator_6(this));
		for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = uidBindings.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpSignatureChain binding = it.Next();
			PgpSignature sig = binding.GetSignature().GetSignature();
			if (sig.GetHashedSubPackets() != null && sig.GetHashedSubPackets().IsPrimaryUserId()) {
				return binding;
			}
		}
		return uidBindings.IsEmpty() ? null : uidBindings.Get(0);
	}

	/*
	 * Return all identities ({@link OpenPGPUserId User IDs}, {@link OpenPGPUserAttribute User Attributes}
	 * of the certificate.
	 *
	 * @return identities
	 */
	public virtual List<OpenPgpCertificate.OpenPgpIdentityComponent> GetIdentities() {
		return new ArrayList<OpenPgpCertificate.OpenPgpIdentityComponent>(primaryKey.identityComponents);
	}

	/*
	 * Return the current primary {@link OpenPGPUserId} of the certificate.
	 *
	 * @return primary user id
	 */
	public virtual OpenPgpCertificate.OpenPgpUserId GetPrimaryUserId() {
		return GetPrimaryUserId(new Date());
	}

	/*
	 * Return the {@link OpenPGPUserId} that is considered primary at the given evaluation time.
	 *
	 * @param evaluationTime evaluation time
	 * @return primary user-id at evaluation time
	 */
	public virtual OpenPgpCertificate.OpenPgpUserId GetPrimaryUserId(Date evaluationTime) {
		return primaryKey.GetExplicitOrImplicitPrimaryUserId(evaluationTime);
	}

	/*
	 * Return the {@link OpenPGPUserId} object matching the given user-id {@link String}.
	 *
	 * @param userId user-id
	 * @return user-id
	 */
	public virtual OpenPgpCertificate.OpenPgpUserId GetUserId(string userId) {
		for (Iterator<object> it = primaryKey.GetUserIDs().Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpUserId uid = (OpenPgpCertificate.OpenPgpUserId)(object)it.Next();
			if (uid.GetUserId().Equals(userId)) {
				return uid;
			}
		}
		return null;
	}

	/*
	 * Return the time at which the certificate expires.
	 *
	 * @return expiration time of the certificate
	 */
	public virtual Date GetExpirationTime() {
		return GetExpirationTime(new Date());
	}

	/*
	 * Return the time at which the certificate is expected to expire, considering the given evaluation time.
	 *
	 * @param evaluationTime reference time
	 * @return expiration time at evaluation time
	 */
	public virtual Date GetExpirationTime(Date evaluationTime) {
		return GetPrimaryKey().GetKeyExpirationDateAt(evaluationTime);
	}

	/*
	 * Return a list containing all third-party issued key signatures on the primary key (delegations
	 * and revocations).
	 * Note: This list DOES NOT contain third-party certifications over user-ids.
	 *
	 * @return third-party key signatures
	 */
	public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetAllThirdPartyKeySignatures() {
		List<OpenPgpCertificate.OpenPgpComponentSignature> signatures = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
		signatures.AddAll(GetPrimaryKey().GetThirdPartyCertifications());
		signatures.AddAll(GetPrimaryKey().GetThirdPartyRevocations());
		return signatures;
	}

	/*
	 * Return all {@link OpenPGPSignatureChains} that represent delegations by the given
	 * third-party {@link OpenPGPCertificate} on this certificates primary key.
	 * A delegation is a signature of type {@link PGPSignature#DIRECT_KEY}, which represents a
	 * delegation of trust and can be used to mark the certificate as a trusted introducer.
	 * Each delegation is returned as an {@link OpenPGPSignatureChain} where the delegation
	 * is the leaf link prepended by the binding signature chain of the issuing third-party
	 * certificate component at delegation signature creation time.
	 *
	 * @param thirdPartyCertificate third-party certificate which issued the delegation signatures
	 * @return full signature chains of all delegations by the third-party certificate over this
	 * certificate
	 */
	public virtual OpenPgpCertificate.OpenPgpSignatureChains GetDelegationsBy(OpenPgpCertificate thirdPartyCertificate) {
		return GetPrimaryKey().GetThirdPartySignatureChainsBy(thirdPartyCertificate).GetCertifications();
	}

	/*
	 * Return an {@link OpenPGPSignatureChain} from the given 3rd-party certificate to this certificate,
	 * which represents a delegation of trust.
	 * The delegation is returned as an {@link OpenPGPSignatureChain} where the delegation
	 * is the leaf link prepended by the binding signature chain of the issuing third-party
	 * certificate component at delegation signature creation time.
	 * If no delegation signature is found, return null.
	 *
	 * @param thirdPartyCertificate {@link OpenPGPCertificate} of a 3rd party.
	 * @return full signature chain of the latest delegation issued by the 3rd-party certificate
	 */
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetDelegationBy(OpenPgpCertificate thirdPartyCertificate) {
		return GetDelegationBy(thirdPartyCertificate, new Date());
	}

	/*
	 * Return an {@link OpenPGPSignatureChain} from the given 3rd-party certificate to this certificate,
	 * which represents a delegation of trust at evaluation time.
	 * The delegation is returned as an {@link OpenPGPSignatureChain} where the delegation
	 * is the leaf link prepended by the binding signature chain of the issuing third-party
	 * certificate component at delegation signature creation time.
	 * If no delegation signature is found, return null.
	 *
	 * @param thirdPartyCertificate {@link OpenPGPCertificate} of a 3rd party.
	 * @param evaluationTime        reference time
	 * @return full signature chain of the (at evaluation time) latest delegation issued by the
	 * 3rd-party certificate
	 */
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetDelegationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
		return GetDelegationsBy(thirdPartyCertificate).GetCertificationAt(evaluationTime);
	}

	/*
	 * Return all {@link OpenPGPSignatureChains} that represent revocations of delegations by the given
	 * third-party {@link OpenPGPCertificate} on this certificates primary key.
	 * A delegation revocation is a signature of type {@link PGPSignature#KEY_REVOCATION}, which revokes an earlier
	 * delegation of trust.
	 * Each revocation is returned as an {@link OpenPGPSignatureChain} where the revocation
	 * is the leaf link prepended by the binding signature chain of the issuing third-party
	 * certificate component at revocation signature creation time.
	 *
	 * @param thirdPartyCertificate third-party certificate which issued the revocation signatures
	 * @return full signature chains for all revocations by the third-party certificate over this
	 * certificate
	 */
	public virtual OpenPgpCertificate.OpenPgpSignatureChains GetRevocationsBy(OpenPgpCertificate thirdPartyCertificate) {
		return GetPrimaryKey().GetThirdPartySignatureChainsBy(thirdPartyCertificate).GetRevocations();
	}

	/*
	 * Return an {@link OpenPGPSignatureChain} from the given 3rd-party certificate to this certificate,
	 * which represents a revocation of trust.
	 * The revocation is returned as an {@link OpenPGPSignatureChain} where the revocation
	 * is the leaf link prepended by the binding signature chain of the issuing third-party
	 * certificate component at revocation signature creation time.
	 *
	 * @param thirdPartyCertificate {@link OpenPGPCertificate} of a 3rd party.
	 * @return full signature chain containing the latest revocation issued by the 3rd party
	 * certificate
	 */
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate) {
		return GetRevocationBy(thirdPartyCertificate, new Date());
	}

	/*
	 * Return an {@link OpenPGPSignatureChain} from the given 3rd-party certificate to this certificate,
	 * which (at evaluation time) represents a revocation of trust.
	 * The revocation is returned as an {@link OpenPGPSignatureChain} where the revocation
	 * is the leaf link prepended by the binding signature chain of the issuing third-party
	 * certificate component at revocation signature creation time.
	 *
	 * @param thirdPartyCertificate {@link OpenPGPCertificate} of a 3rd party.
	 * @param evaluationTime        reference time
	 * @return full signature chain containing the (at evaluation time) latest revocation issued
	 * by the 3rd party certificate
	 */
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
		return GetRevocationsBy(thirdPartyCertificate).GetRevocationAt(evaluationTime);
	}

	/*
	 * Component on an OpenPGP certificate.
	 * Components can either be {@link OpenPGPComponentKey keys} or {@link OpenPGPIdentityComponent identities}.
	 */
	public abstract partial class OpenPgpCertificateComponent {
		internal readonly OpenPgpCertificate certificate;

		public OpenPgpCertificateComponent(OpenPgpCertificate certificate) {
			this.certificate = certificate;
		}

		/*
		 * Return this components {@link OpenPGPCertificate}.
		 *
		 * @return certificate
		 */
		public virtual OpenPgpCertificate GetCertificate() {
			return certificate;
		}

		/*
		 * Return a detailed String representation of this component.
		 *
		 * @return detailed String representation
		 */
		public abstract string ToDetailString();

		/*
		 * Return true, if the component is currently validly bound to the certificate.
		 *
		 * @return true if bound
		 */
		public virtual bool IsBound() {
			return IsBoundAt(new Date());
		}

		/*
		 * Return true, if this component is - at evaluation time - properly bound to its certificate.
		 *
		 * @param evaluationTime evaluation time
		 * @return true if bound, false otherwise
		 */
		public virtual bool IsBoundAt(Date evaluationTime) {
			return GetCertificate().IsBound(this, evaluationTime);
		}

		/*
		 * Return all {@link OpenPGPSignatureChains} that bind this component.
		 *
		 * @return signature chains
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetSignatureChains() {
			OpenPgpCertificate.OpenPgpSignatureChains chains = GetCertificate().GetAllSignatureChainsFor(this);
			if (GetPublicComponent() is OpenPgpCertificate.OpenPgpPrimaryKey) {
				OpenPgpCertificate.OpenPgpPrimaryKey pk = (OpenPgpCertificate.OpenPgpPrimaryKey)GetPublicComponent();
				if (!pk.GetUserIDs().IsEmpty()) {
					chains.AddAll(GetCertificate().GetAllSignatureChainsFor(pk.GetUserIDs().Get(0)));
				}
			}
			return chains;
		}

		/*
		 * Return all self-signature chains on components of this certificate.
		 *
		 * @return self-signature chains
		 */
		protected internal virtual OpenPgpCertificate.OpenPgpSignatureChains GetSelfSignatureChains() {
			return GetSignatureChains().FromOrigin(GetCertificate().GetPrimaryKey());
		}

		/*
		 * Return all third-party signature chains originating from the given certificate on this certificate.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @return all signature chains over this component which originate at the given third-party certificate.
		 */
		protected internal virtual OpenPgpCertificate.OpenPgpSignatureChains GetThirdPartySignatureChainsBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetMergedDanglingExternalSignatureChainEndsFrom(thirdPartyCertificate);
		}

		/*
		 * Return the latest self-signature certification binding this component.
		 *
		 * @return latest component certification signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetCertification() {
			return GetCertification(new Date());
		}

		/*
		 * Return the (at evaluation time) latest self certification signature binding this component.
		 *
		 * @param evaluationTime reference time
		 * @return latest component certification signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetCertification(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain certification = GetSelfSignatureChains().GetCertificationAt(evaluationTime);
			if (certification != null) {
				return certification.GetSignature();
			}
			return null;
		}

		/*
		 * Return the latest revocation signature on this component.
		 *
		 * @return latest revocation
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation() {
			return GetRevocation(new Date());
		}

		/*
		 * Return the (at evaluation time) latest self revocation signature revoking this component.
		 *
		 * @param evaluationTime reference time
		 * @return latest component revocation signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain revocation = GetSelfSignatureChains().GetRevocationAt(evaluationTime);
			if (revocation != null) {
				return revocation.GetSignature();
			}
			return null;
		}

		/*
		 * Return a list of all third-party-issued certifying
		 * {@link OpenPGPComponentSignature OpenPGPComponentSignatures} on this component.
		 *
		 * @return all third-party issued certification signatures on this component.
		 */
		public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetThirdPartyCertifications() {
			OpenPgpCertificate.OpenPgpSignatureChains allChains = GetSignatureChains();
			List<OpenPgpCertificate.OpenPgpComponentSignature> thirdPartyCertifications = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			foreach (OpenPgpCertificate.OpenPgpSignatureChain chain in allChains) {
				if (chain.IsCertification() && chain.GetRootLinkIssuer() == null) {
					thirdPartyCertifications.Add(chain.GetSignature());
				}
			}
			return thirdPartyCertifications;
		}

		/*
		 * Return a list of all third-party-issued revoking
		 * {@link OpenPGPComponentSignature OpenPGPComponentSignatures} on this component.
		 *
		 * @return all third-party issued revocation signatures on this component.
		 */
		public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetThirdPartyRevocations() {
			OpenPgpCertificate.OpenPgpSignatureChains allChains = GetSignatureChains();
			List<OpenPgpCertificate.OpenPgpComponentSignature> thirdPartyRevocations = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			foreach (OpenPgpCertificate.OpenPgpSignatureChain chain in allChains) {
				if (chain.IsRevocation() && chain.GetRootLinkIssuer() == null) {
					thirdPartyRevocations.Add(chain.GetSignature());
				}
			}
			return thirdPartyRevocations;
		}

		/*
		 * Return the latest self-signature on the component.
		 * That might either be a certification signature, or a revocation.
		 *
		 * @return latest self signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature() {
			return GetLatestSelfSignature(new Date());
		}

		/*
		 * Return the (at evaluation time) latest self-signature on the component.
		 * That might either be a certification signature, or a revocation.
		 *
		 * @param evaluationTime reference time
		 * @return latest self signature
		 */
		public abstract OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime);

		/*
		 * Return the public {@link OpenPGPCertificateComponent} that belongs to this component.
		 * For public components (pubkeys, identities...), that's simply this, while secret components
		 * return their corresponding public component.
		 * This is used to properly map secret key and public key components in {@link Map Maps} that use
		 * {@link OpenPGPCertificateComponent components} as map keys.
		 *
		 * @return public certificate component
		 */
		protected internal virtual OpenPgpCertificate.OpenPgpCertificateComponent GetPublicComponent() {
			return this;
		}

		/*
		 * Return the {@link OpenPGPComponentKey} belonging to this {@link OpenPGPCertificateComponent}.
		 * If this {@link OpenPGPCertificateComponent} is an instance of {@link OpenPGPComponentKey},
		 * the method simply returns <pre>this</pre>.
		 * If instead, the {@link OpenPGPCertificateComponent} is an {@link OpenPGPIdentityComponent},
		 * the primary key it is bound to is returned.
		 *
		 * @return {@link OpenPGPComponentKey} of this {@link OpenPGPCertificateComponent}.
		 */
		protected internal abstract OpenPgpCertificate.OpenPgpComponentKey GetKeyComponent();

		/*
		 * Return the {@link KeyFlags} signature subpacket that currently applies to the key.
		 *
		 * @return key flags subpacket
		 */
		public virtual KeyFlags GetKeyFlags() {
			return GetKeyFlags(new Date());
		}

		/*
		 * Return the {@link KeyFlags} signature subpacket that - at evaluation time - applies to the key.
		 *
		 * @param evaluationTime evaluation time
		 * @return key flags subpacket
		 */
		public virtual KeyFlags GetKeyFlags(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.KEY_FLAGS);
			if (subpacket != null) {
				return (KeyFlags)subpacket.GetSubpacket();
			}
			return null;
		}

		/*
		 * Return <pre>true</pre>, if the key has any of the given key flags.
		 * <p>
		 * Note: To check if the key has EITHER flag A or B, call <pre>hasKeyFlags(evalTime, A, B)</pre>.
		 * To instead check, if the key has BOTH flags A AND B, call <pre>hasKeyFlags(evalTime, A | B)</pre>.
		 *
		 * @param evaluationTime evaluation time
		 * @param flags          key flags (see {@link KeyFlags} for possible values)
		 * @return true if the key has ANY of the provided flags
		 */
		public virtual bool HasKeyFlags(Date evaluationTime, params int[] flags) {
			KeyFlags keyFlags = GetKeyFlags(evaluationTime);
			if (keyFlags == null) {
				// Key has no key-flags
				return false;
			}
			// Check if key has the desired key-flags
			for (int i = 0; i < flags.Length; ++i) {
				if (((keyFlags.Flags & flags[i]) == flags[i])) {
					return true;
				}
			}
			return false;
		}

		/*
		 * Return the {@link Features} signature subpacket that currently applies to the key.
		 *
		 * @return feature signature subpacket
		 */
		public virtual Features GetFeatures() {
			return GetFeatures(new Date());
		}

		/*
		 * Return the {@link Features} signature subpacket that - at evaluation time - applies to the key.
		 *
		 * @param evaluationTime evaluation time
		 * @return features subpacket
		 */
		public virtual Features GetFeatures(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.FEATURES);
			if (subpacket != null) {
				return (Features)subpacket.GetSubpacket();
			}
			return null;
		}

		/*
		 * Return the {@link PreferredAEADCiphersuites} that apply to this (sub-)key.
		 * Note: This refers to AEAD preferences as defined in rfc9580, NOT LibrePGP AEAD algorithms.
		 *
		 * @return AEAD algorithm preferences
		 */
		public virtual PreferredAeadCiphersuites GetAEADCipherSuitePreferences() {
			return GetAEADCipherSuitePreferences(new Date());
		}

		/*
		 * Return the {@link PreferredAEADCiphersuites} that - at evaluation time - apply to this (sub-)key.
		 * Note: This refers to AEAD preferences as defined in rfc9580, NOT LibrePGP AEAD algorithms.
		 *
		 * @param evaluationTime evaluation time
		 * @return AEAD algorithm preferences at evaluation time
		 */
		public virtual PreferredAeadCiphersuites GetAEADCipherSuitePreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PREFERRED_AEAD_ALGORITHMS);
			if (subpacket != null) {
				return (PreferredAeadCiphersuites)subpacket.GetSubpacket();
			}
			return null;
		}

		/*
		 * Return the current symmetric encryption algorithm preferences of this (sub-)key.
		 *
		 * @return current preferred symmetric-key algorithm preferences
		 */
		public virtual PreferredAlgorithms GetSymmetricCipherPreferences() {
			return GetSymmetricCipherPreferences(new Date());
		}

		/*
		 * Return the symmetric encryption algorithm preferences of this (sub-)key at evaluation time.
		 *
		 * @param evaluationTime evaluation time
		 * @return current preferred symmetric-key algorithm preferences
		 */
		public virtual PreferredAlgorithms GetSymmetricCipherPreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PREFERRED_SYM_ALGS);
			if (subpacket != null) {
				return (PreferredAlgorithms)subpacket.GetSubpacket();
			}
			return null;
		}

		/*
		 * Return the current signature hash algorithm preferences of this (sub-)key.
		 *
		 * @return hash algorithm preferences
		 */
		public virtual PreferredAlgorithms GetHashAlgorithmPreferences() {
			return GetHashAlgorithmPreferences(new Date());
		}

		/*
		 * Return the signature hash algorithm preferences of this (sub-)key at evaluation time.
		 *
		 * @param evaluationTime evaluation time
		 * @return hash algorithm preferences
		 */
		public virtual PreferredAlgorithms GetHashAlgorithmPreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PREFERRED_HASH_ALGS);
			if (subpacket != null) {
				return (PreferredAlgorithms)subpacket.GetSubpacket();
			}
			return null;
		}

		/*
		 * Return the compression algorithm preferences of this (sub-)key.
		 *
		 * @return compression algorithm preferences
		 */
		public virtual PreferredAlgorithms GetCompressionAlgorithmPreferences() {
			return GetCompressionAlgorithmPreferences(new Date());
		}

		/*
		 * Return the compression algorithm preferences of this (sub-)key at evaluation time.
		 *
		 * @param evaluationTime reference time
		 * @return compression algorithm preferences
		 */
		public virtual PreferredAlgorithms GetCompressionAlgorithmPreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PREFERRED_COMP_ALGS);
			if (subpacket != null) {
				return (PreferredAlgorithms)subpacket.GetSubpacket();
			}
			return null;
		}

		/*
		 * Return the {@link Date}, at which the key expires.
		 *
		 * @return key expiration time
		 */
		public virtual Date GetKeyExpirationDate() {
			return GetKeyExpirationDateAt(new Date());
		}

		/*
		 * Return the {@link Date}, at which the key - at evaluation time - expires.
		 *
		 * @param evaluationTime evaluation time
		 * @return key expiration time
		 */
		public virtual Date GetKeyExpirationDateAt(Date evaluationTime) {
			// Derive key expiration only from a cryptographically valid self-signature /
			// binding, not merely the most recent packet present: an attacker can append
			// an unverified binding signature advertising "never expires" (KeyExpirationTime
			// = 0), and selecting the latest *effective* chain without verifying it - as
			// getLatestSelfSignature() does - would trust that packet.
			OpenPgpCertificate.OpenPgpSignatureChains effective = GetSelfSignatureChains().GetChainsAt(evaluationTime);
			for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = effective.chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (!chain.IsCertification()) {
					continue;
				}
				try {
					if (chain.IsValid()) {
						return chain.GetSignature().GetKeyExpirationTime();
					}
				}
				catch (PgpSignatureException e) {
					// signature could not be verified (e.g. missing issuer) - skip it
				}
			}
			return null;
		}

		/*
		 * Return the {@link SignatureSubpacket} instance of the given subpacketType, which currently applies to
		 * the key. Since subpackets from the Direct-Key signature apply to all subkeys of a certificate,
		 * this method first inspects the signature that immediately applies to this key (e.g. a subkey-binding
		 * signature), and - if the queried subpacket is found in there, returns that instance.
		 * Otherwise, indirectly applying signatures (e.g. Direct-Key signatures) are queried.
		 * That way, preferences from the direct-key signature are considered, but per-key overwrites take precedence.
		 *
		 * @param evaluationTime evaluation time
		 * @param subpacketType  subpacket type that is being searched for
		 * @return subpacket from directly or indirectly applying signature
		 * @see <a href="https://openpgp.dev/book/adv/verification.html#attribute-shadowing">
		 * OpenPGP for application developers - Attribute Shadowing</a>
		 */
		protected internal virtual OpenPgpSignature.OpenPgpSignatureSubpacket GetApplyingSubpacket(Date evaluationTime, int subpacketType) {
			OpenPgpCertificate.OpenPgpSignatureChain binding = GetSelfSignatureChains().GetCertificationAt(evaluationTime);
			if (binding == null) {
				// is not bound
				return null;
			}
			// Check signatures
			try {
				if (!binding.IsValid()) {
					// Binding is incorrect
					return null;
				}
			}
			catch (PgpSignatureException e) {
				// Binding cannot be verified
				return null;
			}
			// find signature "closest to the key", e.g. subkey binding signature
			OpenPgpCertificate.OpenPgpComponentSignature keySignature = binding.GetSignature();
			PgpSignatureSubpacketVector hashedSubpackets = keySignature.GetSignature().GetHashedSubPackets();
			if (hashedSubpackets == null || !hashedSubpackets.HasSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(subpacketType))) {
				if (subpacketType == ISignatureSubpacketTags.KEY_FLAGS && GetPublicComponent() is OpenPgpCertificate.OpenPgpSubkey) {
					// Key Flags apply to the key their signature refers to (RFC9580, section 5.2.3.29) - not inherited
					return null;
				}
				if (subpacketType == ISignatureSubpacketTags.KEY_EXPIRE_TIME && GetPublicComponent() is OpenPgpCertificate.OpenPgpSubkey) {
					// Key Expiration Time is counted from the creation time of the key it is on (RFC9580, section 5.2.3.13) - not inherited
					return null;
				}
				// If the subkey binding signature doesn't carry the desired subpacket,
				//  check direct-key or primary uid sig instead
				OpenPgpCertificate.OpenPgpSignatureChain preferenceBinding = GetCertificate().GetPreferenceSignature(evaluationTime);
				if (preferenceBinding == null) {
					// No direct-key / primary uid sig found -> No subpacket
					return null;
				}
				keySignature = preferenceBinding.GetSignature();
				hashedSubpackets = keySignature.GetSignature().GetHashedSubPackets();
			}
			// else -> attribute from DK sig is shadowed by SB sig
			// Extract subpacket from hashed area
			SignatureSubpacket subpacket = hashedSubpackets.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(subpacketType));
			if (subpacket == null) {
				return null;
			}
			return OpenPgpSignature.OpenPgpSignatureSubpacket.Hashed(subpacket, keySignature);
		}

		/*
		 * Find all third-party {@link OpenPGPComponentSignature component signatures} on this component, which
		 * were issued by the given third-party certificate. Find the {@link OpenPGPSignatureChains} binding the
		 * issuing component key and append the third-party signatures as leaf links. Return all such chains.
		 * This is a utility method for third-party signature chain evaluation.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @return dangling external signatures with issuer signature chains prepended
		 */
		protected virtual OpenPgpCertificate.OpenPgpSignatureChains GetMergedDanglingExternalSignatureChainEndsFrom(OpenPgpCertificate thirdPartyCertificate) {
			OpenPgpCertificate.OpenPgpSignatureChains chainsBy = new OpenPgpCertificate.OpenPgpSignatureChains(this);
			OpenPgpCertificate.OpenPgpSignatureChains allChains = GetCertificate().GetAllSignatureChainsFor(this);
			for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = allChains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain.Link rootLink = it.Next().GetRootLink();
				for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> thirdPartyKeys = thirdPartyCertificate.GetKeys().Iterator(); thirdPartyKeys.HasNext(); ) {
					OpenPgpCertificate.OpenPgpComponentKey issuerKey = thirdPartyKeys.Next();
					if (KeyIdentifier.Matches(rootLink.GetSignature().GetKeyIdentifiers(), issuerKey.GetKeyIdentifier(), true) && MayHaveIssued(issuerKey, rootLink.GetSignature())) {
						OpenPgpCertificate.OpenPgpSignatureChain externalChain = issuerKey.GetSelfSignatureChains().GetChainAt(rootLink.GetSignature().GetCreationTime());
						if (externalChain == null) {
							// issuing key not validly bound at signature creation time
							continue;
						}
						externalChain = externalChain.Plus(new OpenPgpCertificate.OpenPgpComponentSignature(rootLink.signature.GetSignature(), issuerKey, this));
						chainsBy.Add(externalChain);
					}
				}
			}
			return chainsBy;
		}

		/*
		 * Return true if the given component key of a third-party certificate is permitted to have
		 * issued the given signature over a component of this certificate.
		 * <p>
		 * A key identifier only says which component key made a signature, not whether that
		 * component was granted the authority to make it. RFC 9580 Section 5.2.3.29 gives the
		 * certification flag ({@link KeyFlags#CERTIFY_OTHER}, "This key may be used to certify
		 * other keys") separately from the data-signing flag ({@link KeyFlags#SIGN_DATA}), which
		 * is what lets a certificate keep an offline certification primary key alongside online
		 * subkeys. Honouring a third-party certification or trust delegation from a subkey that
		 * was never granted the certification flag would hand that subkey the primary key's
		 * authority to bind identities and delegate introducer trust, so such a signature is not
		 * treated as issued by the certificate at all.
		 * <p>
		 * A primary key is accepted whatever its key flags say: it is certification-capable by
		 * construction - it binds the certificate's own user-ids and subkeys - and certificates
		 * that carry no key flags subpacket at all are common, where
		 * {@link OpenPGPComponentKey#isCertificationKey(Date)} answers false for want of a
		 * subpacket to read rather than because authority was withheld.
		 * <p>
		 * Revocations are deliberately outside this rule: declining to honour a third-party
		 * revocation keeps trust alive rather than withdrawing it, which is the more dangerous way
		 * to be wrong.
		 *
		 * @param issuerKey component key of the third-party certificate matching the signature's issuer
		 * @param signature third-party signature over a component of this certificate
		 * @return true if the signature may be attributed to the third-party certificate
		 */
		internal bool MayHaveIssued(OpenPgpCertificate.OpenPgpComponentKey issuerKey, OpenPgpCertificate.OpenPgpComponentSignature signature) {
			if (issuerKey.IsPrimaryKey() || signature.IsRevocation()) {
				return true;
			}
			return issuerKey.IsCertificationKey(signature.GetCreationTime());
		}
	}

	/*
	 * OpenPGP Signature made over some {@link OpenPGPCertificateComponent} on a {@link OpenPGPCertificate}.
	 */
	public partial class OpenPgpComponentSignature : OpenPgpSignature {
		internal readonly OpenPgpCertificate.OpenPgpCertificateComponent target;

		/*
		 * Component signature.
		 *
		 * @param signature signature
		 * @param issuer    key that issued the signature.
		 *                  Is nullable (e.g. for 3rd party sigs where the certificate is not available).
		 * @param target    signed certificate component
		 */
		public OpenPgpComponentSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpCertificateComponent target) : base(signature, issuer) {
			this.target = target;
		}

		/*
		 * Return the {@link OpenPGPComponentKey} that issued this signature.
		 *
		 * @return issuer
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentKey GetIssuerComponent() {
			return GetIssuer();
		}

		/*
		 * Return the {@link OpenPGPCertificateComponent} that this signature was calculated over.
		 *
		 * @return target
		 */
		public virtual OpenPgpCertificate.OpenPgpCertificateComponent GetTargetComponent() {
			return target;
		}

		/*
		 * Return the {@link OpenPGPComponentKey} that this signature is calculated over.
		 * Contrary to {@link #getTargetComponent()}, which returns the actual target, this method returns the
		 * {@link OpenPGPComponentKey} "closest" to the target.
		 * For a subkey-binding signature, this is the target subkey, while for an identity-binding signature
		 * (binding for a user-id or attribute) the return value is the {@link OpenPGPComponentKey} which
		 * carries the identity.
		 *
		 * @return target key component of the signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentKey GetTargetKeyComponent() {
			if (GetTargetComponent() is OpenPgpCertificate.OpenPgpIdentityComponent) {
				// Identity signatures indirectly authenticate the primary key
				return ((OpenPgpCertificate.OpenPgpIdentityComponent)GetTargetComponent()).GetPrimaryKey();
			}
			if (GetTargetComponent() is OpenPgpCertificate.OpenPgpComponentKey) {
				// Key signatures authenticate the target key
				return (OpenPgpCertificate.OpenPgpComponentKey)GetTargetComponent();
			}
			throw new System.ArgumentException("Unknown target type.");
		}

		/*
		 * Return the key expiration time stored in the signature.
		 *
		 * @return key expiration time
		 */
		public virtual Date GetKeyExpirationTime() {
			PgpSignatureSubpacketVector hashed = signature.GetHashedSubPackets();
			if (hashed == null) {
				// v3 sigs have no expiration
				return null;
			}
			long exp = hashed.GetKeyExpirationTime();
			if (exp < 0) {
				throw new Org.BouncyCastle.Sharpen.RuntimeException("Negative key expiration time");
			}
			if (exp == 0L) {
				// Explicit or implicit no expiration
				return null;
			}
			return new Date(GetTargetKeyComponent().GetCreationTime().GetTime() + 1000 * exp);
		}

		/*
		 * Verify this signature.
		 *
		 * @throws PGPSignatureException if the signature cannot be verified successfully
		 */
		public virtual void Verify() {
			Verify(GetIssuerCertificate().implementation);
		}

		/*
		 * Verify this signature.
		 *
		 * @param implementation OpenPGP implementation
		 * @throws PGPSignatureException if the signature cannot be verified successfully
		 */
		public virtual void Verify(OpenPgpImplementation implementation) {
			Verify(implementation.PgpContentVerifierBuilderProvider(), implementation.Policy());
		}

		/*
		 * Verify this signature.
		 *
		 * @param contentVerifierBuilderProvider provider for verifiers
		 * @param policy                         algorithm policy
		 * @throws PGPSignatureException if the signature cannot be verified successfully
		 */
		public virtual void Verify(IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider, IOpenPgpPolicy policy) {
			if (issuer == null) {
				// No issuer available
				throw new MissingIssuerCertException(this, "Issuer certificate unavailable.");
			}
			Sanitize(issuer, policy);
			// Direct-Key signature
			if (signature.SignatureType == PgpSignature.DirectKey || signature.SignatureType == PgpSignature.KeyRevocation) {
				VerifyKeySignature(issuer, target.GetKeyComponent(), contentVerifierBuilderProvider);
			}
			else if (signature.SignatureType == PgpSignature.SubkeyBinding) {
				// For signing-capable subkeys, check the embedded primary key binding signature
				VerifyEmbeddedPrimaryKeyBinding(contentVerifierBuilderProvider, policy, GetCreationTime());
				// Binding signature MUST NOT predate the subkey itself
				if (((OpenPgpCertificate.OpenPgpSubkey)target).GetCreationTime().After(Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime))) {
					isCorrect = false;
					throw new MalformedOpenPgpSignatureException(this, "Subkey binding signature predates subkey creation time.");
				}
				VerifyKeySignature(issuer, (OpenPgpCertificate.OpenPgpSubkey)target, contentVerifierBuilderProvider);
			}
			else if (signature.SignatureType == PgpSignature.SubkeyRevocation) {
				// Binding signature MUST NOT predate the subkey itself
				if (((OpenPgpCertificate.OpenPgpSubkey)target).GetCreationTime().After(Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime))) {
					isCorrect = false;
					throw new MalformedOpenPgpSignatureException(this, "Subkey revocation signature predates subkey creation time.");
				}
				VerifyKeySignature(issuer, (OpenPgpCertificate.OpenPgpSubkey)target, contentVerifierBuilderProvider);
			}
			else if (target is OpenPgpCertificate.OpenPgpUserId) {
				VerifyUserIdSignature(issuer, (OpenPgpCertificate.OpenPgpUserId)target, contentVerifierBuilderProvider);
			}
			else if (target is OpenPgpCertificate.OpenPgpUserAttribute) {
				VerifyUserAttributeSignature(issuer, (OpenPgpCertificate.OpenPgpUserAttribute)target, contentVerifierBuilderProvider);
			}
			else {
				throw new PgpSignatureException("Unexpected signature type: " + GetType());
			}
		}

		/*
		 * Verify a signature of type {@link PGPSignature#PRIMARYKEY_BINDING}, which is typically embedded as
		 * {@link org.bouncycastle.bcpg.sig.EmbeddedSignature} inside a signature of type
		 * {@link PGPSignature#SUBKEY_BINDING} for a signing capable subkey.
		 *
		 * @param contentVerifierBuilderProvider provider for content verifier builders
		 * @param policy                         algorithm policy
		 * @param signatureCreationTime          creation time of the signature
		 * @throws PGPSignatureException if an exception happens during signature verification
		 */
		internal void VerifyEmbeddedPrimaryKeyBinding(IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider, IOpenPgpPolicy policy, Date signatureCreationTime) {
			if (signature.GetHashedSubPackets() == null) {
				return;
			}
			int keyFlags = signature.GetHashedSubPackets().GetKeyFlags();
			if ((keyFlags & KeyFlags.SignData) != KeyFlags.SignData) {
				// Non-signing key - no embedded primary key binding sig required
				return;
			}
			OpenPgpCertificate.OpenPgpComponentKey subkey = GetTargetKeyComponent();
			// Signing subkey needs embedded primary key binding signature
			List<PgpSignature> embeddedSignatures = new ArrayList<PgpSignature>();
			try {
				PgpSignatureList sigList = signature.GetHashedSubPackets().GetEmbeddedSignatures();
				AddSignatures(embeddedSignatures, sigList);
				sigList = signature.GetUnhashedSubPackets().GetEmbeddedSignatures();
				AddSignatures(embeddedSignatures, sigList);
			}
			catch (PgpException e) {
				throw new PgpSignatureException("Cannot extract embedded signature.", e);
			}
			if (embeddedSignatures.IsEmpty()) {
				throw new MalformedOpenPgpSignatureException(this, "Signing key SubkeyBindingSignature MUST contain embedded PrimaryKeyBindingSignature.");
			}
			PgpSignatureException exception = null;
			for (Iterator<PgpSignature> it = embeddedSignatures.Iterator(); it.HasNext(); ) {
				PgpSignature primaryKeyBinding = it.Next();
				OpenPgpCertificate.OpenPgpComponentSignature backSig = new OpenPgpCertificate.OpenPgpComponentSignature(primaryKeyBinding, subkey, issuer);
				if (primaryKeyBinding.SignatureType != PgpSignature.PrimaryKeyBinding) {
					exception = new PgpSignatureException("Unexpected embedded signature type: " + primaryKeyBinding.SignatureType);
					continue;
				}
				if (!backSig.IsEffectiveAt(signatureCreationTime)) {
					exception = new PgpSignatureException("Embedded PrimaryKeyBinding signature is expired or not yet effective.");
					continue;
				}
				try {
					backSig.Sanitize(subkey, policy);
					// needs to be called last to prevent false positives
					backSig.VerifyKeySignature(subkey, issuer, contentVerifierBuilderProvider);
					// valid -> return successfully
					return;
				}
				catch (PgpSignatureException e) {
					exception = e;
				}
			}
			// if we end up here, it means we have only found invalid sigs
			throw exception;
		}

		internal static void AddSignatures(List<PgpSignature> embeddedSignatures, PgpSignatureList sigList) {
			for (Iterator<PgpSignature> it = sigList.Iterator(); it.HasNext(); ) {
				embeddedSignatures.Add(it.Next());
			}
		}

		/*
		 * Verify a signature of type {@link PGPSignature#DIRECT_KEY}, {@link PGPSignature#KEY_REVOCATION},
		 * {@link PGPSignature#SUBKEY_BINDING} or {@link PGPSignature#SUBKEY_REVOCATION}.
		 *
		 * @param issuer                         issuing component key
		 * @param target                         targeted component key
		 * @param contentVerifierBuilderProvider provider for content verifier builders
		 * @throws PGPSignatureException if an exception happens during signature verification
		 */
		protected virtual void VerifyKeySignature(OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpComponentKey target, IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider) {
			this.isTested = true;
			try {
				signature.Init(contentVerifierBuilderProvider, issuer.GetPGPPublicKey());
				if (signature.SignatureType == PgpSignature.DirectKey || signature.SignatureType == PgpSignature.KeyRevocation) {
					// Direct-Key Signature
					isCorrect = signature.VerifyCertification(target.GetPGPPublicKey());
				}
				else if (signature.SignatureType == PgpSignature.PrimaryKeyBinding) {
					isCorrect = signature.VerifyCertification(target.GetPGPPublicKey(), issuer.GetPGPPublicKey());
				}
				else {
					// Subkey Binding Signature
					isCorrect = signature.VerifyCertification(issuer.GetPGPPublicKey(), target.GetPGPPublicKey());
				}
				if (!isCorrect) {
					throw new IncorrectOpenPgpSignatureException(this, "Key Signature is not correct.");
				}
			}
			catch (PgpException e) {
				this.isCorrect = false;
				throw new PgpSignatureException("Key Signature could not be verified.", e);
			}
			catch (System.InvalidCastException e) {
				this.isCorrect = false;
				throw new PgpSignatureException("Key Signature could not be verified.", e);
			}
		}

		/*
		 * Verify a certification signature over an {@link OpenPGPUserId}.
		 * The signature is of type {@link PGPSignature#DEFAULT_CERTIFICATION}, {@link PGPSignature#NO_CERTIFICATION},
		 * {@link PGPSignature#CASUAL_CERTIFICATION}, {@link PGPSignature#POSITIVE_CERTIFICATION} or
		 * {@link PGPSignature#CERTIFICATION_REVOCATION}.
		 *
		 * @param issuer                         issuing component key
		 * @param target                         targeted userid
		 * @param contentVerifierBuilderProvider provider for content verifier builders
		 * @throws PGPSignatureException if an exception happens during signature verification
		 */
		protected virtual void VerifyUserIdSignature(OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpUserId target, IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider) {
			this.isTested = true;
			try {
				signature.Init(contentVerifierBuilderProvider, issuer.GetPGPPublicKey());
				isCorrect = signature.VerifyCertification(target.GetRawUserId(), target.GetPrimaryKey().GetPGPPublicKey());
				if (!isCorrect) {
					throw new IncorrectOpenPgpSignatureException(this, "UserID Signature is not correct.");
				}
			}
			catch (PgpException e) {
				this.isCorrect = false;
				throw new PgpSignatureException("UserID Signature could not be verified.", e);
			}
			catch (System.InvalidCastException e) {
				this.isCorrect = false;
				throw new PgpSignatureException("UserID Signature could not be verified.", e);
			}
		}

		/*
		 * Verify a certification signature over an {@link OpenPGPUserAttribute}.
		 * The signature is of type {@link PGPSignature#DEFAULT_CERTIFICATION}, {@link PGPSignature#NO_CERTIFICATION},
		 * {@link PGPSignature#CASUAL_CERTIFICATION}, {@link PGPSignature#POSITIVE_CERTIFICATION} or
		 * {@link PGPSignature#CERTIFICATION_REVOCATION}.
		 *
		 * @param issuer                         issuing component key
		 * @param target                         targeted userid
		 * @param contentVerifierBuilderProvider provider for content verifier builders
		 * @throws PGPSignatureException if an exception happens during signature verification
		 */
		protected virtual void VerifyUserAttributeSignature(OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpUserAttribute target, IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider) {
			this.isTested = true;
			try {
				signature.Init(contentVerifierBuilderProvider, issuer.GetPGPPublicKey());
				isCorrect = signature.VerifyCertification(target.GetUserAttribute(), target.GetPrimaryKey().GetPGPPublicKey());
				if (!isCorrect) {
					throw new IncorrectOpenPgpSignatureException(this, "UserAttribute Signature is not correct.");
				}
			}
			catch (PgpException e) {
				this.isCorrect = false;
				throw new PgpSignatureException("Could not verify UserAttribute Signature.", e);
			}
			catch (System.InvalidCastException e) {
				this.isCorrect = false;
				throw new PgpSignatureException("Could not verify UserAttribute Signature.", e);
			}
		}

		protected override string GetTargetDisplay() {
			return target.ToString();
		}
	}

	/*
	 * A component key is either an {@link OpenPGPPrimaryKey}, or an {@link OpenPGPSubkey}.
	 *
	 * @see <a href="https://openpgp.dev/book/certificates.html#layers-of-keys-in-openpgp">
	 * OpenPGP for Application Developers - Layers of keys in OpenPGP</a>
	 */
	public abstract partial class OpenPgpComponentKey : OpenPgpCertificate.OpenPgpCertificateComponent {
		protected readonly PgpPublicKey rawPubkey;

		/*
		 * Constructor.
		 *
		 * @param rawPubkey   public key
		 * @param certificate certificate
		 */
		public OpenPgpComponentKey(PgpPublicKey rawPubkey, OpenPgpCertificate certificate) : base(certificate) {
			this.rawPubkey = rawPubkey;
		}

		/*
		 * Return the underlying {@link PGPPublicKey} of this {@link OpenPGPComponentKey}.
		 *
		 * @return public key
		 */
		public virtual PgpPublicKey GetPGPPublicKey() {
			return rawPubkey;
		}

		/*
		 * Return the {@link KeyIdentifier} of this key.
		 *
		 * @return key identifier
		 */
		public virtual KeyIdentifier GetKeyIdentifier() {
			return rawPubkey.GetKeyIdentifier();
		}

		/*
		 * Return the public key algorithm.
		 *
		 * @return public key algorithm id
		 * @see org.bouncycastle.bcpg.PublicKeyAlgorithmTags
		 */
		public virtual int GetAlgorithm() {
			return ((int)GetPGPPublicKey().Algorithm);
		}

		/*
		 * Return the public key version.
		 *
		 * @return key version
		 */
		public virtual int GetVersion() {
			return GetPGPPublicKey().Version;
		}

		/*
		 * Return the creation time of this key.
		 *
		 * @return creation time
		 */
		public virtual Date GetCreationTime() {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDate(rawPubkey.CreationTime);
		}

		/*
		 * Return true, if this {@link OpenPGPComponentKey} represents the primary key of an {@link OpenPGPCertificate}.
		 *
		 * @return true if primary, false if subkey
		 */
		public abstract bool IsPrimaryKey();

		public override OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentDKChain = GetSelfSignatureChains().GetChainAt(evaluationTime);
			if (currentDKChain != null && !currentDKChain.chainLinks.IsEmpty()) {
				return currentDKChain.GetSignature();
			}
			return null;
		}

		/*
		 * Return true, if the key is currently marked as encryption key.
		 *
		 * @return true if the key is an encryption key, false otherwise
		 */
		public virtual bool IsEncryptionKey() {
			return IsEncryptionKey(new Date());
		}

		/*
		 * Return true, if the key is - at evaluation time - marked as an encryption key.
		 *
		 * @param evaluationTime evaluation time
		 * @return true if key is an encryption key at evaluation time, false otherwise
		 */
		public virtual bool IsEncryptionKey(Date evaluationTime) {
			return IsEncryptionKey(evaluationTime, KeyFlags.EncryptComms, KeyFlags.EncryptStorage);
		}

		/*
		 * Return true, if the key is - at evaluation time - marked as an encryption key and carries any of the given
		 * key flags.
		 * <b>
		 * Note: To check if the key has EITHER flag A or B, call <pre>isEncryptionKey(evalTime, A, B)</pre>.
		 * To instead check, if the key has BOTH flags A AND B, call <pre>isEncryptionKey(evalTime, A | B)</pre>.
		 *
		 * @param evaluationTime evaluation time
		 * @param keyFlags       key flags
		 * @return true if the key is an encryption key for any of the given key flags
		 */
		public virtual bool IsEncryptionKey(Date evaluationTime, params int[] keyFlags) {
			if (!rawPubkey.IsEncryptionKey) {
				// Skip keys that are not encryption-capable by algorithm
				return false;
			}
			return HasKeyFlags(evaluationTime, keyFlags);
		}

		/*
		 * Return true, if the key is currently marked as a signing key for message signing.
		 *
		 * @return true, if key is currently signing key
		 */
		public virtual bool IsSigningKey() {
			return IsSigningKey(new Date());
		}

		/*
		 * Return true, if the key is - at evaluation time - marked as signing key for message signing.
		 *
		 * @param evaluationTime evaluation time
		 * @return true if key is signing key at evaluation time
		 */
		public virtual bool IsSigningKey(Date evaluationTime) {
			if (!PublicKeyUtils.IsSigningAlgorithm(((int)rawPubkey.Algorithm))) {
				// Key is not signing-capable by algorithm
				return false;
			}
			return HasKeyFlags(evaluationTime, KeyFlags.SignData);
		}

		/*
		 * Return true, if the key is currently marked as certification key that can sign 3rd-party certificates.
		 *
		 * @return true, if key is certification key
		 */
		public virtual bool IsCertificationKey() {
			return IsCertificationKey(new Date());
		}

		/*
		 * Return true, if the key is - at evaluation time - marked as certification key that can sign 3rd-party
		 * certificates.
		 *
		 * @param evaluationTime evaluation time
		 * @return true if key is certification key at evaluation time
		 */
		public virtual bool IsCertificationKey(Date evaluationTime) {
			if (!PublicKeyUtils.IsSigningAlgorithm(((int)rawPubkey.Algorithm))) {
				// Key is not signing-capable by algorithm
				return false;
			}
			return HasKeyFlags(evaluationTime, KeyFlags.CertifyOther);
		}

		protected internal override OpenPgpCertificate.OpenPgpComponentKey GetKeyComponent() {
			// This already IS a component key
			return this;
		}

		public override int GetHashCode() {
			return GetPGPPublicKey().GetHashCode();
		}

		public override bool Equals(object obj) {
			if (obj == null) {
				return false;
			}
			if ((object)this == (object)obj) {
				return true;
			}
			if (!(obj is OpenPgpCertificate.OpenPgpComponentKey)) {
				return false;
			}
			OpenPgpCertificate.OpenPgpComponentKey other = (OpenPgpCertificate.OpenPgpComponentKey)obj;
			return GetPGPPublicKey().Equals(other.GetPGPPublicKey());
		}
	}

	/*
	 * The primary key of a {@link OpenPGPCertificate}.
	 */
	public partial class OpenPgpPrimaryKey : OpenPgpCertificate.OpenPgpComponentKey {
		public override string ToString() {
			return "PrimaryKey[" + Long.ToHexString(GetKeyIdentifier().GetKeyId()).ToUpperCase(Locale.GetDefault()) + "]";
		}

		public override string ToDetailString() {
			return "PrimaryKey[" + GetKeyIdentifier() + "] (" + UtcUtil.Format(GetCreationTime()) + ")";
		}

		protected internal readonly List<OpenPgpCertificate.OpenPgpIdentityComponent> identityComponents;

		public OpenPgpPrimaryKey(PgpPublicKey rawPubkey, OpenPgpCertificate certificate) : base(rawPubkey, certificate) {
			this.identityComponents = new ArrayList<OpenPgpCertificate.OpenPgpIdentityComponent>();
			Iterator<byte[]> userIds = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetRawUserIds(), (Iterator<byte[]>)null);
			while (userIds.HasNext()) {
				identityComponents.Add(new OpenPgpCertificate.OpenPgpUserId(userIds.Next(), this));
			}
			Iterator<PgpUserAttributeSubpacketVector> userAttributes = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetUserAttributes(), (Iterator<PgpUserAttributeSubpacketVector>)null);
			while (userAttributes.HasNext()) {
				identityComponents.Add(new OpenPgpCertificate.OpenPgpUserAttribute(userAttributes.Next(), this));
			}
		}

		public override bool IsPrimaryKey() {
			return true;
		}

		/*
		 * Return the latest DirectKey self-signature on this primary key.
		 *
		 * @return latest direct key self-signature.
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetLatestDirectKeySelfSignature() {
			return GetLatestDirectKeySelfSignature(new Date());
		}

		/*
		 * Return the (at evaluation time) latest DirectKey self-signature on this primary key.
		 *
		 * @param evaluationTime reference time
		 * @return latest (at evaluation time) direct key self-signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetLatestDirectKeySelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentDKChain = GetCertificate().GetSelfSignatureChainsFor(this).GetCertificationAt(evaluationTime);
			if (currentDKChain != null && !currentDKChain.chainLinks.IsEmpty()) {
				return currentDKChain.GetSignature();
			}
			return null;
		}

		/*
		 * Return the latest KeyRevocation self-signature on this primary key.
		 *
		 * @return latest key revocation self-signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetLatestKeyRevocationSelfSignature() {
			return GetLatestKeyRevocationSelfSignature(new Date());
		}

		/*
		 * Return the (at evaluation time) latest KeyRevocation self-signature on this primary key.
		 *
		 * @param evaluationTime reference time
		 * @return latest (at evaluation time) key revocation self-signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetLatestKeyRevocationSelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentRevocationChain = GetCertificate().GetSelfSignatureChainsFor(this).GetRevocationAt(evaluationTime);
			if (currentRevocationChain != null && !currentRevocationChain.chainLinks.IsEmpty()) {
				return currentRevocationChain.GetSignature();
			}
			return null;
		}

		public override OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime) {
			List<OpenPgpCertificate.OpenPgpComponentSignature> signatures = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			OpenPgpCertificate.OpenPgpComponentSignature directKeySig = GetLatestDirectKeySelfSignature(evaluationTime);
			if (directKeySig != null) {
				signatures.Add(directKeySig);
			}
			OpenPgpCertificate.OpenPgpComponentSignature keyRevocation = GetLatestKeyRevocationSelfSignature(evaluationTime);
			if (keyRevocation != null) {
				signatures.Add(keyRevocation);
			}
			for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = GetCertificate().GetIdentities().Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpComponentSignature identitySig = it.Next().GetLatestSelfSignature(evaluationTime);
				if (identitySig != null) {
					signatures.Add(identitySig);
				}
			}
			OpenPgpCertificate.OpenPgpComponentSignature latest = null;
			for (Iterator<OpenPgpCertificate.OpenPgpComponentSignature> it = signatures.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpComponentSignature signature = it.Next();
				if (latest == null || signature.GetCreationTime().After(latest.GetCreationTime())) {
					latest = signature;
				}
			}
			return latest;
		}

		/*
		 * Return all {@link OpenPGPUserId OpenPGPUserIds} on this key.
		 *
		 * @return user ids
		 */
		public virtual List<OpenPgpCertificate.OpenPgpUserId> GetUserIDs() {
			List<OpenPgpCertificate.OpenPgpUserId> userIds = new ArrayList<OpenPgpCertificate.OpenPgpUserId>();
			for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = identityComponents.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpIdentityComponent identity = it.Next();
				if (identity is OpenPgpCertificate.OpenPgpUserId) {
					userIds.Add((OpenPgpCertificate.OpenPgpUserId)identity);
				}
			}
			return userIds;
		}

		/*
		 * Return a {@link List} containing all currently valid {@link OpenPGPUserId OpenPGPUserIds} on this
		 * primary key.
		 *
		 * @return valid userids
		 */
		public virtual List<OpenPgpCertificate.OpenPgpUserId> GetValidUserIds() {
			return GetValidUserIDs(new Date());
		}

		/*
		 * Return a {@link List} containing all valid (at evaluation time) {@link OpenPGPUserId OpenPGPUserIds}
		 * on this primary key.
		 *
		 * @param evaluationTime reference time
		 * @return valid (at evaluation time) userids
		 */
		public virtual List<OpenPgpCertificate.OpenPgpUserId> GetValidUserIDs(Date evaluationTime) {
			List<OpenPgpCertificate.OpenPgpUserId> userIds = new ArrayList<OpenPgpCertificate.OpenPgpUserId>();
			for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = identityComponents.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpIdentityComponent identity = it.Next();
				if (identity is OpenPgpCertificate.OpenPgpUserId && identity.IsBoundAt(evaluationTime)) {
					userIds.Add((OpenPgpCertificate.OpenPgpUserId)identity);
				}
			}
			return userIds;
		}

		/*
		 * Return the {@link OpenPGPUserId}, which is - at evaluation time - explicitly marked as primary.
		 *
		 * @param evaluationTime evaluation time
		 * @return explicit primary userid
		 */
		public virtual OpenPgpCertificate.OpenPgpUserId GetExplicitPrimaryUserId(Date evaluationTime) {
			// Return the latest, valid, explicitly marked as primary UserID
			OpenPgpSignature latestBinding = null;
			OpenPgpCertificate.OpenPgpUserId latestUid = null;
			for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = GetUserIDs().Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpUserId userId = it.Next();
				OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = userId.GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PRIMARY_USER_ID);
				if (subpacket == null) {
					// Not bound at this time, or not explicit
					continue;
				}
				PrimaryUserId primaryUserId = (PrimaryUserId)subpacket.GetSubpacket();
				if (!primaryUserId.IsPrimaryUserId()) {
					// explicitly marked as not primary
					continue;
				}
				if (latestBinding == null || subpacket.GetSignature().GetCreationTime().After(latestBinding.GetCreationTime())) {
					latestBinding = subpacket.GetSignature();
					latestUid = userId;
				}
			}
			return latestUid;
		}

		/*
		 * Return the {@link OpenPGPUserId}, which is - at evaluation time - considered primary,
		 * either because it is explicitly marked as primary userid, or because it is implicitly primary
		 * (e.g. because it is the sole user-id on the key).
		 *
		 * @param evaluationTime evaluation time
		 * @return primary user-id
		 */
		public virtual OpenPgpCertificate.OpenPgpUserId GetExplicitOrImplicitPrimaryUserId(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpUserId explicitPrimaryUserId = GetExplicitPrimaryUserId(evaluationTime);
			if (explicitPrimaryUserId != null) {
				return explicitPrimaryUserId;
			}
			// If no explicitly marked, valid primary UserID is found, return the oldest, valid UserId instead.
			OpenPgpSignature oldestBinding = null;
			OpenPgpCertificate.OpenPgpUserId oldestUid = null;
			for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = GetUserIDs().Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpUserId userId = it.Next();
				OpenPgpCertificate.OpenPgpSignatureChain chain = userId.GetSignatureChains().GetCertificationAt(evaluationTime);
				if (chain == null) {
					// Not valid at this time
					continue;
				}
				OpenPgpSignature binding = chain.GetSignature();
				if (oldestBinding == null || binding.GetCreationTime().Before(oldestBinding.GetCreationTime())) {
					oldestBinding = binding;
					oldestUid = userId;
				}
			}
			return oldestUid;
		}

		/*
		 * Return all {@link OpenPGPUserAttribute OpenPGPUserAttributes} on this key.
		 *
		 * @return user attributes
		 */
		public virtual List<OpenPgpCertificate.OpenPgpUserAttribute> GetUserAttributes() {
			List<OpenPgpCertificate.OpenPgpUserAttribute> userAttributes = new ArrayList<OpenPgpCertificate.OpenPgpUserAttribute>();
			for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = identityComponents.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpIdentityComponent identity = it.Next();
				if (identity is OpenPgpCertificate.OpenPgpUserAttribute) {
					userAttributes.Add((OpenPgpCertificate.OpenPgpUserAttribute)identity);
				}
			}
			return userAttributes;
		}

		/*
		 * Return all direct-key and key-revocation signatures on the primary key.
		 *
		 * @return key signatures
		 */
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetKeySignatures() {
			Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetSignatures(), (Iterator<PgpSignature>)null);
			List<OpenPgpCertificate.OpenPgpComponentSignature> list = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			while (iterator.HasNext()) {
				PgpSignature sig = iterator.Next();
				int type = sig.SignatureType;
				if (type != PgpSignature.DirectKey && type != PgpSignature.KeyRevocation) {
					continue;
				}
				// try to find issuer for self-signature
				OpenPgpCertificate.OpenPgpComponentKey issuer = GetCertificate().GetSigningKeyFor(sig);
				list.Add(new OpenPgpCertificate.OpenPgpComponentSignature(sig, issuer, this));
			}
			return list;
		}

		/*
		 * Return all signatures on the given {@link OpenPGPUserId}.
		 *
		 * @param identity user-id
		 * @return list of user-id signatures
		 */
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetUserIdSignatures(OpenPgpCertificate.OpenPgpUserId identity) {
			Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetSignaturesForId(identity.GetRawUserId()), (Iterator<PgpSignature>)null);
			return SignIterToList(identity, iterator);
		}

		/*
		 * Return all signatures on the given {@link OpenPGPUserAttribute}.
		 *
		 * @param identity user-attribute
		 * @return list of user-attribute signatures
		 */
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetUserAttributeSignatures(OpenPgpCertificate.OpenPgpUserAttribute identity) {
			Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetSignaturesForUserAttribute(identity.GetUserAttribute()), (Iterator<PgpSignature>)null);
			return SignIterToList(identity, iterator);
		}

		internal List<OpenPgpCertificate.OpenPgpComponentSignature> SignIterToList(OpenPgpCertificate.OpenPgpIdentityComponent identity, Iterator<PgpSignature> iterator) {
			List<OpenPgpCertificate.OpenPgpComponentSignature> list = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			while (iterator.HasNext()) {
				PgpSignature sig = iterator.Next();
				// try to find issuer for self-signature
				OpenPgpCertificate.OpenPgpComponentKey issuer = GetCertificate().GetSigningKeyFor(sig);
				list.Add(new OpenPgpCertificate.OpenPgpComponentSignature(sig, issuer, identity));
			}
			return list;
		}
	}

	/*
	 * A subkey on a {@link OpenPGPCertificate}.
	 */
	public partial class OpenPgpSubkey : OpenPgpCertificate.OpenPgpComponentKey {
		public OpenPgpSubkey(PgpPublicKey rawPubkey, OpenPgpCertificate certificate) : base(rawPubkey, certificate) {
		}

		public override bool IsPrimaryKey() {
			return false;
		}

		public override string ToString() {
			return "Subkey[" + Long.ToHexString(GetKeyIdentifier().GetKeyId()).ToUpperCase(Locale.GetDefault()) + "]";
		}

		public override string ToDetailString() {
			return "Subkey[" + GetKeyIdentifier() + "] (" + UtcUtil.Format(GetCreationTime()) + ")";
		}

		/*
		 * Return all subkey-binding and -revocation signatures on the subkey.
		 *
		 * @return subkey signatures
		 */
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetKeySignatures() {
			Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetSignatures(), (Iterator<PgpSignature>)null);
			List<OpenPgpCertificate.OpenPgpComponentSignature> list = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			while (iterator.HasNext()) {
				PgpSignature sig = iterator.Next();
				int type = sig.SignatureType;
				if (type != PgpSignature.SubkeyBinding && type != PgpSignature.SubkeyRevocation) {
					continue;
				}
				// try to find issuer for self-signature
				OpenPgpCertificate.OpenPgpComponentKey issuer = GetCertificate().GetSigningKeyFor(sig);
				list.Add(new OpenPgpCertificate.OpenPgpComponentSignature(sig, issuer, this));
			}
			return list;
		}
	}

	/*
	 * An identity bound to the {@link OpenPGPPrimaryKey} of a {@link OpenPGPCertificate}.
	 * An identity may either be a {@link OpenPGPUserId} or (deprecated) {@link OpenPGPUserAttribute}.
	 */
	public abstract partial class OpenPgpIdentityComponent : OpenPgpCertificate.OpenPgpCertificateComponent {
		internal readonly OpenPgpCertificate.OpenPgpPrimaryKey primaryKey;

		public OpenPgpIdentityComponent(OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : base(primaryKey.GetCertificate()) {
			this.primaryKey = primaryKey;
		}

		/*
		 * Return the primary key, which this identity belongs to.
		 *
		 * @return primary key
		 */
		public virtual OpenPgpCertificate.OpenPgpPrimaryKey GetPrimaryKey() {
			return primaryKey;
		}

		public override OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentChain = GetSelfSignatureChains().GetChainAt(evaluationTime);
			if (currentChain != null && !currentChain.chainLinks.IsEmpty()) {
				return currentChain.GetSignature();
			}
			return null;
		}

		protected internal override OpenPgpCertificate.OpenPgpComponentKey GetKeyComponent() {
			return primaryKey;
		}

		/*
		 * Return all third-party certification signatures issued by the third-party certificate over
		 * this component.
		 * Each certification is returned as an {@link OpenPGPSignatureChain} where the certification
		 * is the leaf link prepended by the binding signature chain of the issuing third-party
		 * certificate component at certification signature creation time.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @return all certifications by the third-party cert as full signature chains
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetCertificationsBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetThirdPartySignatureChainsBy(thirdPartyCertificate).GetCertifications();
		}

		/*
		 * Return the latest third-party certification signature issued by the third-party certificate
		 * over this component.
		 * The certification is returned as an {@link OpenPGPSignatureChain} where the certification
		 * is the leaf link prepended by the binding signature chain of the issuing third-party
		 * certificate component at certification signature creation time.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @return latest certification by the third-party cert as full signature chain
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetCertificationBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetCertificationBy(thirdPartyCertificate, new Date());
		}

		/*
		 * Return the - at evaluation time - latest third-party certification signature issued by the
		 * third-party certificate over this component.
		 * The certification is returned as an {@link OpenPGPSignatureChain} where the certification
		 * is the leaf link prepended by the binding signature chain of the issuing third-party
		 * certificate component at certification signature creation time.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @param evaluationTime        reference time
		 * @return at reference time latest certification by the third-party cert as full signature chain
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetCertificationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
			return GetCertificationsBy(thirdPartyCertificate).GetCertificationAt(evaluationTime);
		}

		/*
		 * Return all third-party revocation signatures issued by the third-party certificate over
		 * this component.
		 * Each revocation is returned as an {@link OpenPGPSignatureChain} where the revocation is the
		 * leaf link prepended by the binding signature chain of the issuing third-party certificate
		 * component at revocation signature creation time.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @return all revocations by the third-party cert as full signature chains
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetRevocationsBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetMergedDanglingExternalSignatureChainEndsFrom(thirdPartyCertificate).GetRevocations();
		}

		/*
		 * Return the latest third-party revocation signature issued by the third-party certificate
		 * over this component.
		 * The revocation is returned as an {@link OpenPGPSignatureChain} where the revocation is the
		 * leaf link prepended by the binding signature chain of the issuing third-party certificate
		 * component at revocation signature creation time.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @return latest revocation by the third-party cert as full signature chain
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetRevocationBy(thirdPartyCertificate, new Date());
		}

		/*
		 * Return the - at evaluation time - latest third-party revocation signature issued by the
		 * third-party certificate over this component.
		 * The revocation is returned as an {@link OpenPGPSignatureChain} where the revocation is the
		 * leaf link prepended by the binding signature chain of the issuing third-party certificate
		 * component at revocation signature creation time.
		 *
		 * @param thirdPartyCertificate third-party certificate
		 * @param evaluationTime        reference time
		 * @return at reference time latest revocation by the third-party cert as full signature chain
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
			return GetRevocationsBy(thirdPartyCertificate).GetRevocationAt(evaluationTime);
		}

		public override string ToDetailString() {
			return ToString();
		}
	}

	/*
	 * A UserId.
	 */
	public partial class OpenPgpUserId : OpenPgpCertificate.OpenPgpIdentityComponent {
		internal readonly byte[] rawUserId;

		internal readonly string userId;

		public OpenPgpUserId(string userId, OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : this(global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(userId), primaryKey) {
		}

		/*
		 * Create a user-id component from the bytes of its user-id packet. RFC 9580 only
		 * recommends UTF-8 for user-ids, so the bytes are kept as they are: certifications over
		 * the user-id are found and verified over these bytes, whatever their encoding.
		 *
		 * @param rawUserId user-id packet content
		 * @param primaryKey primary key the user-id belongs to
		 */
		public OpenPgpUserId(byte[] rawUserId, OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : base(primaryKey) {
			this.rawUserId = Arrays.Clone(rawUserId);
			this.userId = global::Org.BouncyCastle.Utilities.Strings.FromUtf8ByteArray(rawUserId, true);
		}

		/*
		 * Return the {@link String} representation of the {@link OpenPGPUserId}. A user-id that is
		 * not valid UTF-8 is decoded leniently, malformed input replaced, so the returned string is
		 * for display; {@link #getRawUserId()} returns the bytes certifications are made over.
		 *
		 * @return user-id
		 */
		public virtual string GetUserId() {
			return userId;
		}

		/*
		 * Return the user-id as the bytes of its user-id packet.
		 *
		 * @return user-id bytes
		 */
		public virtual byte[] GetRawUserId() {
			return Arrays.Clone(rawUserId);
		}

		public override string ToString() {
			return "UserID[" + userId + "]";
		}

		public override bool Equals(object obj) {
			if (obj == null) {
				return false;
			}
			if ((object)this == (object)obj) {
				return true;
			}
			if (!(obj is OpenPgpCertificate.OpenPgpUserId)) {
				return false;
			}
			return Arrays.AreEqual(rawUserId, ((OpenPgpCertificate.OpenPgpUserId)obj).rawUserId);
		}

		public override int GetHashCode() {
			return Arrays.HashCode(rawUserId);
		}
	}

	/*
	 * A UserAttribute.
	 * Use of UserAttributes is deprecated in RFC9580.
	 */
	public partial class OpenPgpUserAttribute : OpenPgpCertificate.OpenPgpIdentityComponent {
		internal readonly PgpUserAttributeSubpacketVector userAttribute;

		public OpenPgpUserAttribute(PgpUserAttributeSubpacketVector userAttribute, OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : base(primaryKey) {
			this.userAttribute = userAttribute;
		}

		/*
		 * Return the underlying {@link PGPUserAttributeSubpacketVector} representing this {@link OpenPGPUserAttribute}.
		 *
		 * @return user attribute subpacket vector
		 */
		public virtual PgpUserAttributeSubpacketVector GetUserAttribute() {
			return userAttribute;
		}

		public override string ToString() {
			return "UserAttribute" + userAttribute.ToString();
		}
	}

	/*
	 * Chain of {@link OpenPGPSignature signatures}.
	 * Such a chain originates from a certificates primary key and points towards some certificate component that
	 * is bound to a certificate.
	 * As for example a subkey can only be bound by a primary key that holds either at least one
	 * direct-key self-signature or at least one user-id binding signature, multiple signatures may form
	 * a validity chain.
	 * Another example is a third-party certification over a user-id or certificates primary key. Here, the chain
	 * originates from the certifiers primary key and ends at the user-id or primary key of the signee.
	 * An {@link OpenPGPSignatureChain} can either be a certification
	 * ({@link #isCertification()}), e.g. it represents a positive binding,
	 * or it can be a revocation ({@link #isRevocation()}) which invalidates a positive binding.
	 * <p>
	 * Example:
	 * <pre>
	 *                           v-----------\
	 *           [PRIMARY KEY 0xAAAA]         \
	 *            /         \       \         |
	 *           /           \       \__(DIRECT KEY SIG #0)
	 *   (USERID BINDING #1) |
	 *          |    (SUBKEY BINDING #2)
	 *          v           |
	 *  [USERID Alice]      v
	 *                  [SUBKEY 0xAABB]
	 * </pre>
	 * Here, the certificates components are bound like follows:
	 * <ul>
	 *     <li>Primary Key {@code 0xAAAA}: {@code [0xAAAA->#0->0xAAAA]}</li>
	 *     <li>UserID {@code Alice}: {@code [0xAAAA->#0->#1->Alice]}</li>
	 *     <li>Subkey {@code 0xAABB}: {@code [0xAAAA->#0->#2->0xAABB]}</li>
	 * </ul>
	 * Note: If the certificate does not carry a direct-key self-signature, the primary user-id
	 * binding would be used as root link in its place.
	 * A binding can also be a revocation. In such case, the whole chain represents a revocation.
	 * <p>
	 * In Web-of-Trust scenarios, signature chains can span multiple certificates.
	 * <p>
	 * Example:
	 * <pre>
	 *                               ________________
	 *                              v               |
	 *               [PRIMARY KEY 0xAAAA]---(DIRECT KEY SIG #0)
	 *               /         |     \
	 *  (USERID BINDING #1)    |      \
	 *        |                |  (DELEGATION #2)-->[PRIMARY KEY 0xBBBB]
	 *        |                \                            |
	 *        v                 \                  (USERID BINDING #3)
	 * [USERID Alice]      (CERTIFICATION #4)               |
	 *                             \                        v
	 *                              \________________>[USERID Bob]
	 * </pre>
	 * Here, Alice delegated trust to Bob by issuing a direct key delegation signature ({@code #0})
	 * over Bobs primary key, as well as a 3rd-party certification signature for UserID Bob.
	 * Now there are the following paths of trust from Alice's certificate down to Bobs certificate:
	 * <ul>
	 *     <li>Bobs Certificate (primary key {@code 0xBBBB}): {@code [0xAAAA->#0->#2->0xBBBB}</li>
	 *     <li>Bobs UserID {@code Bob}: {@code [0xAAAA->#0->#4->Bob}</li>
	 * </ul>
	 * Note, that certificate {@code 0xAAAA} holds signatures {@code #0,#1}, while
	 * certificate {@code 0xBBBB} holds signatures {@code #2,#3,#4}.
	 */
	public partial class OpenPgpSignatureChain : Comparable<OpenPgpCertificate.OpenPgpSignatureChain>, Iterable<OpenPgpCertificate.OpenPgpSignatureChain.Link> {
		internal readonly List<OpenPgpCertificate.OpenPgpSignatureChain.Link> chainLinks = new ArrayList<OpenPgpCertificate.OpenPgpSignatureChain.Link>();

		internal OpenPgpSignatureChain(OpenPgpCertificate.OpenPgpSignatureChain.Link rootLink) {
			this.chainLinks.Add(rootLink);
		}

		internal OpenPgpSignatureChain(List<OpenPgpCertificate.OpenPgpSignatureChain.Link> links) {
			this.chainLinks.AddAll(links);
		}

		// copy constructor
		internal OpenPgpSignatureChain(OpenPgpCertificate.OpenPgpSignatureChain copy) : this(copy.chainLinks) {
		}

		/*
		 * Return the signature from the leaf of the chain, which directly applies to the
		 * {@link OpenPGPCertificateComponent}.
		 *
		 * @return signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetSignature() {
			return GetLeafLink().GetSignature();
		}

		/*
		 * Return the first revocation signature in the chain, or null if the chain does not contain any revocations.
		 *
		 * @return first revocation signature
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation() {
			foreach (OpenPgpCertificate.OpenPgpComponentSignature signature in GetSignatures()) {
				if (signature.IsRevocation()) {
					return signature;
				}
			}
			return null;
		}

		/*
		 * Return a List of all signatures in the chain.
		 *
		 * @return list of signatures
		 */
		public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetSignatures() {
			List<OpenPgpCertificate.OpenPgpComponentSignature> signatures = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			foreach (OpenPgpCertificate.OpenPgpSignatureChain.Link link in chainLinks) {
				signatures.Add(link.GetSignature());
			}
			return signatures;
		}

		/*
		 * Return an NEW instance of the {@link OpenPGPSignatureChain} with the new link appended.
		 *
		 * @param sig signature
		 * @return new instance
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain Plus(OpenPgpCertificate.OpenPgpComponentSignature sig) {
			if (GetLeafLinkTargetKey() != sig.GetIssuerComponent()) {
				throw new System.ArgumentException("Chain head is not equal to link issuer.");
			}
			OpenPgpCertificate.OpenPgpSignatureChain chain = new OpenPgpCertificate.OpenPgpSignatureChain(this);
			chain.chainLinks.Add(OpenPgpCertificate.OpenPgpSignatureChain.Link.Create(sig));
			return chain;
		}

		/*
		 * Factory method for creating an {@link OpenPGPSignatureChain} with only a single link.
		 *
		 * @param sig signature
		 * @return chain
		 */
		public static OpenPgpCertificate.OpenPgpSignatureChain Direct(OpenPgpCertificate.OpenPgpComponentSignature sig) {
			return new OpenPgpCertificate.OpenPgpSignatureChain(OpenPgpCertificate.OpenPgpSignatureChain.Link.Create(sig));
		}

		/*
		 * Return the very first link in the chain.
		 * This is typically a link that originates from the issuing certificates primary key.
		 *
		 * @return root link
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain.Link GetRootLink() {
			return chainLinks.Get(0);
		}

		/*
		 * Return the issuer of the root link. This is typically the issuing certificates primary key.
		 *
		 * @return root links issuer
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentKey GetRootLinkIssuer() {
			return GetRootLink().GetSignature().GetIssuer();
		}

		/*
		 * Return the last link in the chain, which applies to the chains target component.
		 *
		 * @return leaf link
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain.Link GetLeafLink() {
			return chainLinks.Get(chainLinks.Size() - 1);
		}

		/*
		 * Return the {@link OpenPGPComponentKey} to which the leaf link applies to.
		 * For subkey binding signatures, this is the subkey.
		 * For user-id certification signatures, it is the primary key.
		 *
		 * @return target key component of the leaf link
		 */
		public virtual OpenPgpCertificate.OpenPgpComponentKey GetLeafLinkTargetKey() {
			return GetSignature().GetTargetKeyComponent();
		}

		/*
		 * Return true, if the chain only consists of non-revocation signatures and is therefore a certification chain.
		 *
		 * @return true if the chain is a certification, false if it contains a revocation link.
		 */
		public virtual bool IsCertification() {
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
				if (it.Next() is OpenPgpCertificate.OpenPgpSignatureChain.Revocation) {
					return false;
				}
			}
			return true;
		}

		/*
		 * Return true, if the chain contains at least one revocation signature.
		 *
		 * @return true if the chain is a revocation.
		 */
		public virtual bool IsRevocation() {
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
				if (it.Next() is OpenPgpCertificate.OpenPgpSignatureChain.Revocation) {
					return true;
				}
			}
			return false;
		}

		/*
		 * Return true, if the chain contains at least one link that represents a hard revocation.
		 *
		 * @return true if chain is hard revocation, false if it is a certification or soft revocation
		 */
		public virtual bool IsHardRevocation() {
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
				if (it.Next().signature.signature.IsHardRevocation()) {
					return true;
				}
			}
			return false;
		}

		/*
		 * Return the date since which this signature chain is valid.
		 * This is the creation time of the most recent link in the chain.
		 *
		 * @return most recent signature creation time
		 */
		public virtual Date GetSince() {
			Date latestDate = null;
			for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = chainLinks.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain.Link link = (OpenPgpCertificate.OpenPgpSignatureChain.Link)it.Next();
				OpenPgpCertificate.OpenPgpComponentSignature signature = link.GetSignature();
				Date currentDate = signature.GetCreationTime();
				if (latestDate == null || currentDate.After(latestDate)) {
					latestDate = currentDate;
				}
			}
			return latestDate;
		}

		//        public Date getSince()
		//        {
		//            // Find most recent chain link
		// //            return chainLinks.stream()
		// //                .map(it -> it.signature)
		// //                .max(Comparator.comparing(OpenPGPComponentSignature::getCreationTime))
		// //                .map(OpenPGPComponentSignature::getCreationTime)
		// //                .orElse(null);
		//            return chainLinks.stream()
		//                .map(new Function<Link, Object>()
		//                {
		//                    @Override
		//                    public OpenPGPComponentSignature apply(Link it)
		//                    {
		//                        return it.signature; // Replace lambda: `it -> it.signature`
		//                    }
		//
		//                })
		//                .max(new Comparator<Object>()
		//                {
		//                    @Override
		//                    public int compare(Object o1, Object o2)
		//                    {
		//                        // Replace method reference: `Comparator.comparing(OpenPGPComponentSignature::getCreationTime)`
		//                        return ((OpenPGPComponentSignature)o1).getCreationTime().compareTo(((OpenPGPComponentSignature)o2).getCreationTime());
		//                    }
		//                })
		//                .map(new Function<Object, Date>()
		//                {
		//                    @Override
		//                    public Date apply(Object sig)
		//                    {
		//                        return ((OpenPGPComponentSignature)sig).getCreationTime(); // Replace method reference: `OpenPGPComponentSignature::getCreationTime`
		//                    }
		//                })
		//                .orElse(null);
		//        }
		/*
		 * Return the date until which the chain link is valid.
		 * This is the earliest expiration time of any signature in the chain.
		 *
		 * @return earliest expiration time
		 */
		public virtual Date GetUntil() {
			Date soonestExpiration = null;
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain.Link link = it.Next();
				Date until = link.Until();
				if (until != null) {
					soonestExpiration = (soonestExpiration == null) ? until : (until.Before(soonestExpiration) ? until : soonestExpiration);
				}
			}
			return soonestExpiration;
		}

		/*
		 * Return true if the chain is effective at the given evaluation date, meaning all link signatures have
		 * been created before the evaluation time, and none signature expires before the evaluation time.
		 *
		 * @param evaluationDate reference time
		 * @return true if chain is effective at evaluation date
		 */
		public virtual bool IsEffectiveAt(Date evaluationDate) {
			if (IsHardRevocation()) {
				return true;
			}
			Date since = GetSince();
			Date until = GetUntil();
			// since <= eval <= until
			return !evaluationDate.Before(since) && (until == null || !evaluationDate.After(until));
		}

		/*
		 * Return true if the signature chain is valid, meaning all its chain links are valid.
		 *
		 * @return true if chain is valid
		 * @throws PGPSignatureException if an exception occurs during signature verification
		 */
		public virtual bool IsValid() {
			OpenPgpCertificate.OpenPgpComponentKey rootKey = GetRootLinkIssuer();
			if (rootKey == null) {
				throw new MissingIssuerCertException(GetRootLink().signature, "Missing issuer certificate.");
			}
			OpenPgpCertificate cert = rootKey.GetCertificate();
			return IsValid(cert.implementation.PgpContentVerifierBuilderProvider(), cert.policy);
		}

		/*
		 * Return true if the signature chain is valid, meaning all its chain links are valid.
		 *
		 * @param contentVerifierBuilderProvider provider for content verifier builders
		 * @param policy                         algorithm policy
		 * @return true if chain is valid
		 * @throws PGPSignatureException if an exception occurs during signature verification
		 */
		public virtual bool IsValid(IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider, IOpenPgpPolicy policy) {
			bool correct = true;
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain.Link link = it.Next();
				if (!link.signature.isTested) {
					link.Verify(contentVerifierBuilderProvider, policy);
				}
				if (!link.signature.isCorrect) {
					correct = false;
				}
			}
			return correct;
		}

		public override string ToString() {
			StringBuilder b = new StringBuilder();
			string until = GetUntil() == null ? "EndOfTime" : UtcUtil.Format(GetUntil());
			b.Append("From ").Append(UtcUtil.Format(GetSince())).Append(" until ").Append(until).Append("\n");
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain.Link link = it.Next();
				b.Append("  ").Append(link.ToString()).Append("\n");
			}
			return b.ToString();
		}

		public virtual int CompareTo(OpenPgpCertificate.OpenPgpSignatureChain other) {
			if (this == other) {
				return 0;
			}
			if (IsHardRevocation()) {
				return -1;
			}
			if (other.IsHardRevocation()) {
				return 1;
			}
			int compare = -GetRootLink().Since().CompareTo(other.GetRootLink().Since());
			if (compare != 0) {
				return compare;
			}
			compare = -GetLeafLink().Since().CompareTo(other.GetLeafLink().Since());
			if (compare != 0) {
				return compare;
			}
			if (IsRevocation()) {
				return 1;
			}
			return -1;
		}

		public virtual global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> Iterator() {
			return chainLinks.Iterator();
		}

		/*
		 * Link in a {@link OpenPGPSignatureChain}.
		 */
		public abstract partial class Link {
			protected internal readonly OpenPgpCertificate.OpenPgpComponentSignature signature;

			public Link(OpenPgpCertificate.OpenPgpComponentSignature signature) {
				this.signature = signature;
			}

			/*
			 * Return the {@link Date} since when the link is effective.
			 * This is the creation time of the signature.
			 *
			 * @return signature creation time
			 */
			public virtual Date Since() {
				return signature.GetCreationTime();
			}

			/*
			 * Return the {@link Date} until the signature is effective.
			 * This is, depending on which event is earlier in time, either the signature expiration time,
			 * or the key expiration time.
			 *
			 * @return time until the link is valid
			 */
			public virtual Date Until() {
				Date backSigExpiration = GetBackSigExpirationTime();
				Date expirationTime = signature.GetExpirationTime();
				if (expirationTime == null) {
					return backSigExpiration;
				}
				if (backSigExpiration == null || expirationTime.Before(backSigExpiration)) {
					return expirationTime;
				}
				return backSigExpiration;
			}

			/*
			 * Return the expiration time of the primary key binding signature.
			 *
			 * @return primary key binding signature expiration time
			 */
			internal Date GetBackSigExpirationTime() {
				if (signature.GetSignature().SignatureType != PgpSignature.SubkeyBinding) {
					return null;
				}
				PgpSignatureSubpacketVector hashedSubpackets = signature.GetSignature().GetHashedSubPackets();
				if (hashedSubpackets == null) {
					return null;
				}
				int keyFlags = signature.GetSignature().GetHashedSubPackets().GetKeyFlags();
				if ((keyFlags & KeyFlags.SignData) != KeyFlags.SignData) {
					return null;
				}
				try {
					PgpSignatureList embeddedSigs = hashedSubpackets.GetEmbeddedSignatures();
					if (!embeddedSigs.IsEmpty) {
						OpenPgpCertificate.OpenPgpComponentSignature backSig = new OpenPgpCertificate.OpenPgpComponentSignature(embeddedSigs.Get(0), GetSignature().GetTargetKeyComponent(), GetSignature().GetIssuer());
						return backSig.GetExpirationTime();
					}
					return null;
				}
				catch (PgpException e) {
					return null;
				}
			}

			/*
			 * Verify the link signature.
			 *
			 * @param contentVerifierBuilderProvider provider for content verifier builders
			 * @param policy                         algorithm policy
			 * @return true if the signature is valid, false otherwise
			 * @throws PGPSignatureException if an exception occurs during signature verification
			 */
			public virtual bool Verify(IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider, IOpenPgpPolicy policy) {
				signature.Verify(contentVerifierBuilderProvider, policy);
				// throws if invalid
				return true;
			}

			public override string ToString() {
				return signature.ToString();
			}

			/*
			 * Factory method for creating Links from component signatures.
			 * Returns either a {@link Certification} in case the signature is a binding,
			 * or a {@link Revocation} in case the signature is a revocation signature.
			 *
			 * @param signature component signature
			 * @return link
			 */
			public static OpenPgpCertificate.OpenPgpSignatureChain.Link Create(OpenPgpCertificate.OpenPgpComponentSignature signature) {
				if (signature.IsRevocation()) {
					return new OpenPgpCertificate.OpenPgpSignatureChain.Revocation(signature);
				}
				else {
					return new OpenPgpCertificate.OpenPgpSignatureChain.Certification(signature);
				}
			}

			/*
			 * Return the signature of the link.
			 *
			 * @return signature
			 */
			public virtual OpenPgpCertificate.OpenPgpComponentSignature GetSignature() {
				return signature;
			}
		}

		/*
		 * "Positive" signature chain link.
		 */
		public partial class Certification : OpenPgpCertificate.OpenPgpSignatureChain.Link {
			/*
			 * Positive certification.
			 *
			 * @param signature signature
			 */
			public Certification(OpenPgpCertificate.OpenPgpComponentSignature signature) : base(signature) {
			}
		}

		/*
		 * "Negative" signature chain link.
		 */
		public partial class Revocation : OpenPgpCertificate.OpenPgpSignatureChain.Link {
			/*
			 * Revocation.
			 *
			 * @param signature signature
			 */
			public Revocation(OpenPgpCertificate.OpenPgpComponentSignature signature) : base(signature) {
			}

			public override Date Since() {
				if (signature.signature.IsHardRevocation()) {
					// hard revocations are valid retroactively, so we return the beginning of time here
					return new Date(0L);
				}
				return base.Since();
			}

			public override Date Until() {
				if (signature.signature.IsHardRevocation()) {
					// hard revocations do not expire, so they are effective indefinitely
					return new Date(Long.MAX_VALUE);
				}
				return base.Until();
			}
		}
	}

	/*
	 * Collection of multiple {@link OpenPGPSignatureChain} objects.
	 */
	public partial class OpenPgpSignatureChains : Iterable<OpenPgpCertificate.OpenPgpSignatureChain> {
		internal readonly OpenPgpCertificate.OpenPgpCertificateComponent targetComponent;

		internal readonly TreeSet<OpenPgpCertificate.OpenPgpSignatureChain> chains = new TreeSet<OpenPgpCertificate.OpenPgpSignatureChain>();

		public OpenPgpSignatureChains(OpenPgpCertificate.OpenPgpCertificateComponent component) {
			this.targetComponent = component;
		}

		/*
		 * Add a single chain to the collection.
		 *
		 * @param chain chain
		 */
		public virtual void Add(OpenPgpCertificate.OpenPgpSignatureChain chain) {
			this.chains.Add(chain);
		}

		/*
		 * Add all chains to the collection.
		 *
		 * @param otherChains other chains
		 */
		public virtual void AddAll(OpenPgpCertificate.OpenPgpSignatureChains otherChains) {
			this.chains.AddAll(otherChains.chains);
		}

		/*
		 * Return true if the collection is empty.
		 *
		 * @return true if empty
		 */
		public virtual bool IsEmpty() {
			return chains.IsEmpty();
		}

		/*
		 * Filter for the chains whose signature is made over the key alone: direct-key signatures and
		 * key revocations, leaving out the certifications of user IDs.
		 *
		 * @return direct-key and key revocation signature chains
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains KeySignatures() {
			OpenPgpCertificate.OpenPgpSignatureChains keySigChains = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				int sigType = chain.GetSignature().GetSignature().SignatureType;
				if (sigType == PgpSignature.DirectKey || sigType == PgpSignature.KeyRevocation) {
					keySigChains.Add(chain);
				}
			}
			return keySigChains;
		}

		/*
		 * Filter for certifications.
		 *
		 * @return certification signature chains
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetCertifications() {
			OpenPgpCertificate.OpenPgpSignatureChains certifications = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (chain.IsCertification()) {
					certifications.Add(chain);
				}
			}
			return certifications;
		}

		/*
		 * Filter for revocations.
		 *
		 * @return revocation signature chains
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetRevocations() {
			OpenPgpCertificate.OpenPgpSignatureChains revocations = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (chain.IsRevocation()) {
					revocations.Add(chain);
				}
			}
			return revocations;
		}

		/*
		 * Return the latest positive certification chain for the component which is effective at the given
		 * evaluationTime and cryptographically valid.
		 * <p>
		 * RFC 9580, section 5.2.3.10: "An implementation that encounters multiple self-signatures on the same
		 * object MUST select the most recent valid self-signature and ignore all other self-signatures."
		 * A chain which does not verify is therefore skipped rather than returned, so that an appended
		 * signature which does not verify can neither shadow nor displace an older one which does.
		 *
		 * @param evaluationTime time for which validity of the {@link OpenPGPCertificateComponent} is checked.
		 * @return positive certification chain or null
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetCertificationAt(Date evaluationTime) {
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				bool isEffective = chain.IsEffectiveAt(evaluationTime);
				bool isCertification = chain.IsCertification();
				if (isEffective && isCertification && IsValidChain(chain)) {
					return chain;
				}
			}
			return null;
		}

		/*
		 * Return true if the given chain verifies, false if it does not or cannot be verified.
		 *
		 * @param chain signature chain
		 * @return true if the chain is valid
		 */
		internal static bool IsValidChain(OpenPgpCertificate.OpenPgpSignatureChain chain) {
			try {
				return chain.IsValid();
			}
			catch (PgpSignatureException e) {
				// incorrect, rejected by policy or missing its issuer
				return false;
			}
		}

		/*
		 * Return all {@link OpenPGPSignatureChain} objects, which are valid at the given evaluation time.
		 *
		 * @param evaluationTime reference time
		 * @return valid chains at reference time
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetChainsAt(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChains effectiveChains = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (chain.IsEffectiveAt(evaluationTime)) {
					effectiveChains.Add(chain);
				}
			}
			return effectiveChains;
		}

		/*
		 * Return the latest negative certification chain for the component which is effective at the given
		 * evaluationTime and cryptographically valid. A revocation which does not verify is skipped.
		 *
		 * @param evaluationTime time for which revocation-ness of the {@link OpenPGPCertificateComponent} is checked.
		 * @return negative certification chain or null
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationAt(Date evaluationTime) {
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (chain.IsRevocation() && chain.IsEffectiveAt(evaluationTime) && IsValidChain(chain)) {
					return chain;
				}
			}
			return null;
		}

		/*
		 * Return an {@link OpenPGPSignatureChains} instance with chains with broken self-signatures removed.
		 * This is done by attempting to verify signature chains where possible.
		 * Signatures by third-party keys cannot be verified, so their chains are left as-is.
		 * However, malformed, broken signatures are filtered out by this method, so broken signatures do not
		 * invalidate certificate components.
		 *
		 * @param verifier verifier builder provider
		 * @param policy policy
		 * @return signature chains with broken self-sigs filtered out
		 */
		internal OpenPgpCertificate.OpenPgpSignatureChains RemoveBrokenSelfSigs(IPgpContentVerifierBuilderProvider verifier, IOpenPgpPolicy policy) {
			OpenPgpCertificate.OpenPgpSignatureChains retain = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				bool isSelfSig = chain.GetRootLinkIssuer() != null;
				if (!isSelfSig) {
					retain.Add(chain);
					continue;
				}
				try {
					// Attempt to verify self-signatures
					if (chain.IsValid(verifier, policy)) {
						retain.Add(chain);
					}
				}
				catch (PgpSignatureException e) {
					// Ignore broken chain
				}
			}
			return retain;
		}

		public override string ToString() {
			StringBuilder b = (new StringBuilder(targetComponent.ToDetailString())).Append(" is bound with ").Append(chains.Size()).Append(" chains:").Append("\n");
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				b.Append(chain.ToString());
			}
			return b.ToString();
		}

		/*
		 * Return all {@link OpenPGPSignatureChain} items which originate from the root {@link OpenPGPComponentKey}.
		 *
		 * @param root root key
		 * @return all chains with root key as origin
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChains FromOrigin(OpenPgpCertificate.OpenPgpComponentKey root) {
			OpenPgpCertificate.OpenPgpSignatureChains chainsFromRoot = new OpenPgpCertificate.OpenPgpSignatureChains(root);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (chain.GetRootLinkIssuer() == root) {
					chainsFromRoot.Add(chain);
				}
			}
			return chainsFromRoot;
		}

		/*
		 * Return the latest chain, certification or revocation, which is effective at the given evaluation
		 * time and cryptographically valid. A chain which does not verify is skipped, so that an appended
		 * signature which does not verify - a revocation included - cannot displace one which does.
		 *
		 * @param evaluationDate reference time
		 * @return latest valid chain
		 */
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetChainAt(Date evaluationDate) {
			OpenPgpCertificate.OpenPgpSignatureChains atDate = GetChainsAt(evaluationDate);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = atDate.chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (IsValidChain(chain)) {
					return chain;
				}
			}
			return null;
		}

		public virtual global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> Iterator() {
			return chains.Iterator();
		}
	}

	internal partial interface IKeyFilter {
		bool Test(OpenPgpCertificate.OpenPgpComponentKey key, Date evaluationTime);
	}

	internal sealed class IKeyFilterLambda(System.Func<OpenPgpCertificate.OpenPgpComponentKey, Date, bool> body) : IKeyFilter {
		public bool Test(OpenPgpCertificate.OpenPgpComponentKey a0, Date a1) {
			return body(a0, a1);
		}
	}

	private List<OpenPgpCertificate.OpenPgpComponentKey> FilterKeys(Date evaluationTime, OpenPgpCertificate.IKeyFilter filter) {
		List<OpenPgpCertificate.OpenPgpComponentKey> result = new ArrayList<OpenPgpCertificate.OpenPgpComponentKey>();
		for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = GetKeys().Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpComponentKey key = it.Next();
			if (IsBound(key, evaluationTime) && filter.Test(key, evaluationTime)) {
				result.Add(key);
			}
		}
		return result;
	}

	private void AddSignaturesToChains(List<OpenPgpCertificate.OpenPgpComponentSignature> signatures, OpenPgpCertificate.OpenPgpSignatureChains chains) {
		for (Iterator<OpenPgpCertificate.OpenPgpComponentSignature> it = signatures.Iterator(); it.HasNext(); ) {
			chains.Add(OpenPgpCertificate.OpenPgpSignatureChain.Direct(it.Next()));
		}
	}
}
