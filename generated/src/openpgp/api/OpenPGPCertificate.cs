namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using ArmoredOutputStream = Org.BouncyCastle.Bcpg.ArmoredOutputStream;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using EmbeddedSignature = Org.BouncyCastle.Bcpg.Sig.EmbeddedSignature;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using FingerprintUtilities = Org.BouncyCastle.Bcpg.FingerprintUtilities;
using IPgpContentVerifierBuilderProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpContentVerifierBuilderProvider;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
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

/// <summary>
/// OpenPGP certificates (TPKs - transferable public keys) are long-living structures that may change during
/// their lifetime. A key-holder may add new components like subkeys or identities, along with associated
/// binding self-signatures to the certificate and old components may expire / get revoked at some point.
/// Since any such changes may have an influence on whether a data signature is valid at a given time, or what subkey
/// should be used when generating an encrypted / signed message, an API is needed that provides a view on the
/// certificate that takes into consideration a relevant window in time.
/// </summary>
/// <seealso href="https://openpgp.dev/book/certificates.html#"/>
/// <remarks>
/// Compared to a <see cref="PgpPublicKeyRing"/>, an <see cref="OpenPgpCertificate"/> has been evaluated at (or rather for)
/// a given evaluation time. It offers a clean API for accessing the key-holder's preferences at a specific
/// point in time and makes sure, that relevant self-signatures on certificate components are validated and verified.
/// </remarks>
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

	/// <summary>
	/// Instantiate an <see cref="OpenPgpCertificate"/> from a passed <see cref="PgpKeyRing"/> using the default
	/// <see cref="OpenPgpImplementation"/> and its <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="keyRing">key ring</param>
	public OpenPgpCertificate(PgpKeyRing keyRing) : this(keyRing, OpenPgpImplementation.Instance) {
	}

	/// <summary>
	/// Instantiate an <see cref="OpenPgpCertificate"/> from a parsed <see cref="PgpKeyRing"/>
	/// using the provided <see cref="OpenPgpImplementation"/> and its <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="keyRing">public key ring</param>
	/// <param name="implementation">OpenPGP implementation</param>
	public OpenPgpCertificate(PgpKeyRing keyRing, OpenPgpImplementation implementation) : this(keyRing, implementation, implementation.Policy()) {
	}

	/// <summary>
	/// Instantiate an <see cref="OpenPgpCertificate"/> from a parsed <see cref="PgpKeyRing"/>
	/// using the provided <see cref="OpenPgpImplementation"/> and provided <see cref="IOpenPgpPolicy"/>.
	/// </summary>
	/// <param name="keyRing">public key ring</param>
	/// <param name="implementation">OpenPGP implementation</param>
	/// <param name="policy">OpenPGP policy</param>
	public OpenPgpCertificate(PgpKeyRing keyRing, OpenPgpImplementation implementation, IOpenPgpPolicy policy) {
		this.implementation = implementation;
		this.policy = policy;
		this.keyRing = keyRing;
		this.subkeys = new LinkedHashMap<KeyIdentifier, OpenPgpCertificate.OpenPgpSubkey>();
		this.componentSignatureChains = new LinkedHashMap<OpenPgpCertificate.OpenPgpCertificateComponent, OpenPgpCertificate.OpenPgpSignatureChains>();
		Iterator<PgpPublicKey> rawKeys = Org.BouncyCastle.Sharpen.NetCollections.From(keyRing.PublicKeys, (Iterator<PgpPublicKey>)null);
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

	/// <summary>Return true, if this object is an <see cref="OpenPgpKey"/>, false otherwise.</summary>
	/// <value>true if this is a secret key</value>
	public virtual bool IsSecretKey {
		get {
			return false;
		}
	}

	/// <summary>
	/// Return a <c>List</c> of all <see cref="OpenPgpCertificate.OpenPgpUserId">OpenPGPUserIds</see> on the certificate, regardless of their
	/// validity.
	/// </summary>
	/// <value>all user ids</value>
	public virtual List<OpenPgpCertificate.OpenPgpUserId> AllUserIds {
		get {
			return PrimaryKey.UserIDs;
		}
	}

	/// <summary>
	/// Return a <c>List</c> of all valid <see cref="OpenPgpCertificate.OpenPgpUserId">OpenPGPUserIds</see> on the certificate.
	/// </summary>
	/// <value>valid user ids</value>
	public virtual List<OpenPgpCertificate.OpenPgpUserId> ValidUserIds {
		get {
			return GetValidUserIds(new Date());
		}
	}

	/// <summary>
	/// Return a <c>List</c> containing all <see cref="OpenPgpCertificate.OpenPgpUserId">OpenPGPUserIds</see> that are valid at the given
	/// evaluation time.
	/// </summary>
	/// <param name="evaluationTime">reference time</param>
	/// <returns>user ids that are valid at the given evaluation time</returns>
	public virtual List<OpenPgpCertificate.OpenPgpUserId> GetValidUserIds(Date evaluationTime) {
		return PrimaryKey.GetValidUserIDs(evaluationTime);
	}

	/// <summary>
	/// Get a <c>Map</c> of all public <see cref="OpenPgpCertificate.OpenPgpComponentKey">component keys</see> keyed by their <see cref="KeyIdentifier"/>.
	/// </summary>
	/// <value>all public keys</value>
	public virtual Map<KeyIdentifier, OpenPgpCertificate.OpenPgpComponentKey> PublicKeys {
		get {
			Map<KeyIdentifier, OpenPgpCertificate.OpenPgpComponentKey> keys = new LinkedHashMap<KeyIdentifier, OpenPgpCertificate.OpenPgpComponentKey>();
			keys.Put(primaryKey.KeyIdentifier, primaryKey);
			keys.PutAll(subkeys);
			return keys;
		}
	}

	/// <summary>Return the primary key of the certificate.</summary>
	/// <value>primary key</value>
	public virtual OpenPgpCertificate.OpenPgpPrimaryKey PrimaryKey {
		get {
			return primaryKey;
		}
	}

	/// <summary>
	/// Return a <c>Map</c> containing the subkeys of this certificate, keyed by their <see cref="KeyIdentifier"/>.
	/// Note: This map does NOT contain the primary key (<see cref="OpenPgpCertificate.PrimaryKey"/>).
	/// </summary>
	/// <value>subkeys</value>
	public virtual Map<KeyIdentifier, OpenPgpCertificate.OpenPgpSubkey> Subkeys {
		get {
			return new LinkedHashMap<KeyIdentifier, OpenPgpCertificate.OpenPgpSubkey>(subkeys);
		}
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

	/// <summary>
	/// Return a <c>List</c> containing all <see cref="OpenPgpCertificate.OpenPgpComponentKey">component keys</see> that carry any of the
	/// given key flags at evaluation time.
	///
	/// Note: To get all component keys that have EITHER <see cref="KeyFlags.EncryptComms"/> OR <see cref="KeyFlags.EncryptStorage"/>,
	/// call this method like this:
	/// </summary>
	/// <param name="evaluationTime">reference time</param>
	/// <param name="keyFlags">key flags</param>
	/// <returns>list of keys that carry any of the given key flags at evaluation time</returns>
	/// <remarks>
	/// <code>
	/// keys = getComponentKeysWithFlag(date, KeyFlags.ENCRYPT_COMMS, KeyFlags.ENCRYPT_STORAGE);
	/// </code>
	/// If you instead want to access all keys, that have BOTH flags, you need to <code>|</code> both flags:
	/// <code>
	/// keys = getComponentKeysWithFlag(date, KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE);
	/// </code>
	/// </remarks>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetComponentKeysWithFlag(Date evaluationTime, params int[] keyFlags) {
		return FilterKeys(evaluationTime, new IKeyFilter_1(this, keyFlags));
	}

	/// <summary>
	/// Return a <c>List</c> containing all <see cref="OpenPgpCertificate.OpenPgpCertificateComponent">components</see> of the certificate.
	/// Components are primary key, subkeys and identities (user-ids, user attributes).
	/// </summary>
	/// <value>list of components</value>
	public virtual List<OpenPgpCertificate.OpenPgpCertificateComponent> Components {
		get {
			return new ArrayList<OpenPgpCertificate.OpenPgpCertificateComponent>(componentSignatureChains.KeySet());
		}
	}

	/// <summary>
	/// Return all <see cref="OpenPgpCertificate.OpenPgpComponentKey">OpenPGPComponentKeys</see> in the certificate.
	/// The return value is a <c>List</c> containing the <see cref="OpenPgpCertificate.OpenPgpPrimaryKey"/> and all
	/// <see cref="OpenPgpCertificate.OpenPgpSubkey">OpenPGPSubkeys</see>.
	/// </summary>
	/// <value>list of all component keys</value>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> Keys {
		get {
			List<OpenPgpCertificate.OpenPgpComponentKey> keys = new ArrayList<OpenPgpCertificate.OpenPgpComponentKey>();
			keys.Add(primaryKey);
			keys.AddAll(subkeys.Values());
			return keys;
		}
	}

	/// <summary>
	/// Return a <c>List</c> of all <see cref="OpenPgpCertificate.OpenPgpComponentKey">component keys</see> that are valid right now.
	/// </summary>
	/// <value>all valid keys</value>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> ValidKeys {
		get {
			return GetValidKeys(new Date());
		}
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

	/// <summary>
	/// Return a <c>List</c> of all <see cref="OpenPgpCertificate.OpenPgpComponentKey">component keys</see> that are valid at the given
	/// evaluation time.
	/// </summary>
	/// <param name="evaluationTime">reference time</param>
	/// <returns>all keys that are valid at evaluation time</returns>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetValidKeys(Date evaluationTime) {
		return FilterKeys(evaluationTime, new IKeyFilter_2(this));
	}

	/// <summary>
	/// Return the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> identified by the passed in <see cref="KeyIdentifier"/>.
	/// </summary>
	/// <param name="identifier">key identifier</param>
	/// <returns>component key</returns>
	public virtual OpenPgpCertificate.OpenPgpComponentKey GetKey(KeyIdentifier identifier) {
		if (identifier.MatchesExplicit(PrimaryKey.PGPPublicKey.GetKeyIdentifier())) {
			return primaryKey;
		}
		return subkeys.Get(identifier);
	}

	/// <summary>
	/// Return the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> that likely issued the passed in <see cref="PgpSignature"/>.
	/// </summary>
	/// <param name="signature">signature</param>
	/// <returns>issuer (sub-)key</returns>
	public virtual OpenPgpCertificate.OpenPgpComponentKey GetSigningKeyFor(PgpSignature signature) {
		List<KeyIdentifier> keyIdentifiers = signature.KeyIdentifiers;
		// Subkey binding signatures do not require issuer
		int type = signature.SignatureType;
		if (type == PgpSignature.SubkeyBinding || type == PgpSignature.SubkeyRevocation) {
			return primaryKey;
		}
		// issuer is primary key
		if (KeyIdentifier.Matches(keyIdentifiers, PrimaryKey.KeyIdentifier, true)) {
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

	/// <summary>Return the <see cref="PgpKeyRing"/> that this certificate is based on.</summary>
	/// <value>underlying key ring</value>
	public virtual PgpKeyRing PGPKeyRing {
		get {
			return keyRing;
		}
	}

	/// <summary>Return the underlying <see cref="PgpPublicKeyRing"/>.</summary>
	/// <value>public keys</value>
	public virtual PgpPublicKeyRing PGPPublicKeyRing {
		get {
			if (keyRing is PgpPublicKeyRing) {
				return (PgpPublicKeyRing)keyRing;
			}
			List<PgpPublicKey> list = new ArrayList<PgpPublicKey>();
			for (Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(keyRing.PublicKeys, (Iterator<PgpPublicKey>)null); it.HasNext(); ) {
				list.Add(it.Next());
			}
			return new PgpPublicKeyRing(list);
		}
	}

	/// <summary>Return the <see cref="KeyIdentifier"/> of the certificates primary key.</summary>
	/// <value>primary key identifier</value>
	public virtual KeyIdentifier KeyIdentifier {
		get {
			return primaryKey.KeyIdentifier;
		}
	}

	/// <summary>
	/// Return a list of ALL (sub-)key's identifiers, including those of expired / revoked / unbound keys.
	/// </summary>
	/// <value>all keys identifiers</value>
	public virtual List<KeyIdentifier> AllKeyIdentifiers {
		get {
			List<KeyIdentifier> identifiers = new ArrayList<KeyIdentifier>();
			for (Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(keyRing.PublicKeys, (Iterator<PgpPublicKey>)null); it.HasNext(); ) {
				PgpPublicKey key = it.Next();
				identifiers.Add(key.GetKeyIdentifier());
			}
			return identifiers;
		}
	}

	/// <summary>
	/// Return the current self-certification signature.
	/// This is either a DirectKey signature on the primary key, or the latest self-certification on
	/// a <see cref="OpenPgpCertificate.OpenPgpUserId"/>.
	/// </summary>
	/// <value>latest certification signature</value>
	public virtual OpenPgpCertificate.OpenPgpComponentSignature Certification {
		get {
			return GetCertification(new Date());
		}
	}

	/// <summary>
	/// Return the most recent self-certification signature at evaluation time.
	/// This is either a DirectKey signature on the primary key, or the (at evaluation time) latest
	/// self-certification on an <see cref="OpenPgpCertificate.OpenPgpUserId"/>.
	/// </summary>
	/// <param name="evaluationTime">reference time</param>
	/// <returns>latest certification signature</returns>
	public virtual OpenPgpCertificate.OpenPgpComponentSignature GetCertification(Date evaluationTime) {
		return primaryKey.GetCertification(evaluationTime);
	}

	/// <summary>
	/// Return the most recent revocation signature on the certificate.
	/// This is either a KeyRevocation signature on the primary key, or the latest certification revocation
	/// signature on an <see cref="OpenPgpCertificate.OpenPgpUserId"/>.
	/// </summary>
	/// <value>latest certification revocation</value>
	public virtual OpenPgpCertificate.OpenPgpComponentSignature Revocation {
		get {
			return GetRevocation(new Date());
		}
	}

	/// <summary>
	/// Return the (at evaluation time) most recent revocation signature on the certificate.
	/// This is either a KeyRevocation signature on the primary key, or the latest certification revocation
	/// signature on an <see cref="OpenPgpCertificate.OpenPgpUserId"/>.
	/// </summary>
	/// <param name="evaluationTime">reference time</param>
	/// <returns>latest certification revocation</returns>
	public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation(Date evaluationTime) {
		return primaryKey.GetRevocation(evaluationTime);
	}

	/// <summary>
	/// Return the last time, the key was modified (before right now).
	/// A modification is the addition of a new subkey, or key signature.
	/// </summary>
	/// <value>last modification time</value>
	public virtual Date LastModificationDate {
		get {
			return GetLastModificationDateAt(new Date());
		}
	}

	/// <summary>Return the last time, the key was modified before or at the given evaluation time.</summary>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>last modification time before or at evaluation time</returns>
	public virtual Date GetLastModificationDateAt(Date evaluationTime) {
		Date latestModification = null;
		// Signature creation times
		for (Iterator<OpenPgpCertificate.OpenPgpCertificateComponent> it = Components.Iterator(); it.HasNext(); ) {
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
		for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = Keys.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpComponentKey key = it.Next();
			if (key.CreationTime.After(evaluationTime)) {
				continue;
			}
			if (latestModification == null || key.CreationTime.After(latestModification)) {
				latestModification = key.CreationTime;
			}
		}
		return latestModification;
	}

	/// <summary>
	/// Join two copies of the same <see cref="OpenPgpCertificate"/>, merging its <see cref="OpenPgpCertificate.OpenPgpCertificateComponent">components</see>
	/// into a single instance.
	/// The ASCII armored <c>String</c> might contain more than one <see cref="OpenPgpCertificate"/>.
	/// Items that are not a copy of the base certificate are silently ignored.
	/// </summary>
	/// <param name="certificate">base certificate</param>
	/// <param name="armored">
	/// ASCII armored <c>String</c> containing one or more copies of the same certificate,
	///                    possibly containing a different set of components
	/// </param>
	/// <returns>merged certificate</returns>
	/// <exception cref="PgpException">if a protocol level error occurs</exception>
	/// <remarks>Throws <c>IOException</c> if the armored data cannot be processed</remarks>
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
				PgpPublicKeyRing publicKeys = certificate.PGPPublicKeyRing;
				PgpPublicKey primaryKey = publicKeys.PublicKey;
				for (Iterator<PgpSignature> it = signatures.Iterator(); it.HasNext(); ) {
					primaryKey = PgpPublicKey.AddCertification(primaryKey, it.Next());
				}
				publicKeys = PgpPublicKeyRing.InsertPublicKey(publicKeys, primaryKey);
				return new OpenPgpCertificate(publicKeys, certificate.implementation);
			}
		}
		return null;
	}

	/// <summary>
	/// Join two copies of the same <see cref="OpenPgpCertificate"/>, merging its <see cref="OpenPgpCertificate.OpenPgpCertificateComponent">components</see>
	/// into a single instance.
	/// </summary>
	/// <param name="certificate">base certificate</param>
	/// <param name="other">copy of the same certificate, potentially carrying a different set of components</param>
	/// <returns>merged certificate</returns>
	/// <exception cref="PgpException">if a protocol level error occurs</exception>
	public static OpenPgpCertificate Join(OpenPgpCertificate certificate, OpenPgpCertificate other) {
		PgpPublicKeyRing joined = PgpPublicKeyRing.Join(certificate.PGPPublicKeyRing, other.PGPPublicKeyRing);
		return new OpenPgpCertificate(joined, certificate.implementation);
	}

	/// <summary>Return the primary keys fingerprint in binary format.</summary>
	/// <value>primary key fingerprint</value>
	public virtual byte[] Fingerprint {
		get {
			return primaryKey.PGPPublicKey.Fingerprint;
		}
	}

	/// <summary>Return the primary keys fingerprint as a pretty-printed <c>String</c>.</summary>
	/// <value>pretty-printed primary key fingerprint</value>
	public virtual string PrettyFingerprint {
		get {
			return FingerprintUtilities.PrettifyFingerprint(Fingerprint);
		}
	}

	/// <summary>Return an ASCII armored <c>String</c> containing the certificate.</summary>
	/// <returns>armored certificate</returns>
	/// <remarks>Throws <c>IOException</c> if the cert cannot be encoded</remarks>
	public virtual string ToAsciiArmoredString() {
		return ToAsciiArmoredString(PacketFormat.Roundtrip);
	}

	/// <summary>Return an ASCII armored <c>String</c> containing the certificate.</summary>
	/// <param name="packetFormat">packet length encoding format</param>
	/// <returns>armored certificate</returns>
	/// <remarks>Throws <c>IOException</c> if the cert cannot be encoded</remarks>
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat) {
		ArmoredOutputStream.Builder armorBuilder = ArmoredOutputStream.DoBuilder().ClearHeaders();
		// Add fingerprint comment
		armorBuilder.AddSplitMultilineComment(PrettyFingerprint);
		// Add user-id comments
		for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = PrimaryKey.UserIDs.Iterator(); it.HasNext(); ) {
			armorBuilder.AddEllipsizedComment(it.Next().UserId);
		}
		return ToAsciiArmoredString(packetFormat, armorBuilder);
	}

	/// <summary>
	/// Return an ASCII armored <c>String</c> containing the certificate.
	/// The <see cref="ArmoredOutputStream.Builder"/> can be used to customize the ASCII armor (headers, CRC etc.).
	/// </summary>
	/// <param name="packetFormat">packet length encoding format</param>
	/// <param name="armorBuilder">builder for the ASCII armored output stream</param>
	/// <returns>armored certificate</returns>
	/// <remarks>Throws <c>IOException</c> if the cert cannot be encoded</remarks>
	public virtual string ToAsciiArmoredString(PacketFormat packetFormat, ArmoredOutputStream.Builder armorBuilder) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		ArmoredOutputStream aOut = armorBuilder.Build(bOut);
		aOut.Write(GetEncoded(packetFormat));
		aOut.Close();
		return bOut.ToString();
	}

	/// <summary>Return a byte array containing the binary representation of the certificate.</summary>
	/// <value>binary encoded certificate</value>
	/// <remarks>Throws <c>IOException</c> if the certificate cannot be encoded</remarks>
	public virtual byte[] Encoded {
		get {
			return GetEncoded(PacketFormat.Roundtrip);
		}
	}

	/// <summary>
	/// Return a byte array containing the binary representation of the certificate, encoded using the
	/// given packet length encoding format.
	/// </summary>
	/// <param name="format">packet length encoding format</param>
	/// <returns>binary encoded certificate</returns>
	/// <remarks>Throws <c>IOException</c> if the certificate cannot be encoded</remarks>
	public virtual byte[] GetEncoded(PacketFormat format) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, format);
		// Make sure we export a TPK
		List<PgpPublicKey> list = new ArrayList<PgpPublicKey>();
		for (Iterator<PgpPublicKey> it = Org.BouncyCastle.Sharpen.NetCollections.From(PGPKeyRing.PublicKeys, (Iterator<PgpPublicKey>)null); it.HasNext(); ) {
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
		bool isPrimaryKey = (object)component.PublicComponent == (object)PrimaryKey;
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
		return GetAllSignatureChainsFor(component).FromOrigin(PrimaryKey);
	}

	/// <summary>
	/// Return all <see cref="OpenPgpCertificate.OpenPgpSignatureChain">OpenPGPSignatureChains</see> binding the given
	/// <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/>.
	/// </summary>
	/// <param name="component">certificate component</param>
	/// <returns>all chains of the component</returns>
	private OpenPgpCertificate.OpenPgpSignatureChains GetAllSignatureChainsFor(OpenPgpCertificate.OpenPgpCertificateComponent component) {
		OpenPgpCertificate.OpenPgpSignatureChains chains = new OpenPgpCertificate.OpenPgpSignatureChains(component.PublicComponent);
		chains.AddAll(componentSignatureChains.Get(component.PublicComponent));
		return chains;
	}

	/// <summary>
	/// Process the given <see cref="OpenPgpCertificate.OpenPgpPrimaryKey"/>, parsing all its signatures and identities.
	/// </summary>
	/// <param name="primaryKey">primary key</param>
	private void ProcessPrimaryKey(OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) {
		OpenPgpCertificate.OpenPgpSignatureChains keySignatureChains = new OpenPgpCertificate.OpenPgpSignatureChains(primaryKey);
		List<OpenPgpCertificate.OpenPgpComponentSignature> keySignatures = primaryKey.KeySignatures;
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

	/// <summary>
	/// Process the given <see cref="OpenPgpCertificate.OpenPgpSubkey"/>, parsing all its binding signatures.
	/// </summary>
	/// <param name="subkey">subkey</param>
	private void ProcessSubkey(OpenPgpCertificate.OpenPgpSubkey subkey) {
		List<OpenPgpCertificate.OpenPgpComponentSignature> bindingSignatures = subkey.GetKeySignatures();
		OpenPgpCertificate.OpenPgpSignatureChains subkeyChains = new OpenPgpCertificate.OpenPgpSignatureChains(subkey);
		for (Iterator<OpenPgpCertificate.OpenPgpComponentSignature> it = bindingSignatures.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpComponentSignature sig = it.Next();
			OpenPgpCertificate.OpenPgpComponentKey issuer = subkey.Certificate.GetSigningKeyFor(sig.Signature);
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

	/// <summary>
	/// Return the signature chains of the issuer which a signature it made on another key is combined with.
	/// </summary>
	/// <param name="issuer">issuing key</param>
	/// <returns>the issuer's chains, in order of precedence</returns>
	/// <remarks>
	/// Every chain of the issuer is a prefix of a chain of the key it signed, so the number of chains is the
	/// product of the two signature counts. No more than <c>MAX_ISSUER_CHAINS</c> of the issuer's chains are
	/// used: those which take precedence (hard revocations, then the most recent) and the oldest one, so that
	/// the key stays bound for a time before the most recent chains were made.
	/// </remarks>
	private List<OpenPgpCertificate.OpenPgpSignatureChain> GetIssuerChainsFor(OpenPgpCertificate.OpenPgpComponentKey issuer) {
		List<OpenPgpCertificate.OpenPgpSignatureChain> issuerChains = new ArrayList<OpenPgpCertificate.OpenPgpSignatureChain>();
		OpenPgpCertificate.OpenPgpSignatureChains allChains = componentSignatureChains.Get(issuer.PublicComponent);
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

	/// <summary>
	/// Return true, if the passed in component is - at evaluation time - properly bound to the certificate.
	/// </summary>
	/// <param name="component">OpenPGP certificate component</param>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>true if component is bound at evaluation time, false otherwise</returns>
	private bool IsBound(OpenPgpCertificate.OpenPgpCertificateComponent component, Date evaluationTime) {
		return IsBoundBy(component, PrimaryKey, evaluationTime);
	}

	/// <summary>
	/// Return true, if the passed in component is - at evaluation time - properly bound to the certificate with
	/// a signature chain originating at the passed in root component.
	/// </summary>
	/// <param name="component">OpenPGP certificate component</param>
	/// <param name="root">root certificate component</param>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>true if component is bound at evaluation time, originating at root, false otherwise</returns>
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
		OpenPgpCertificate.OpenPgpComponentKey primaryKey = PrimaryKey;
		if ((object)component.PublicComponent != (object)primaryKey && IsExpired(primaryKey, evaluationTime)) {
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
				return !chain.IsRevocation;
			}
			// Signature is not correct
			return false;
		}
		catch (PgpException e) {
			// Signature verification failed (signature broken?)
			return false;
		}
	}

	/// <summary>
	/// Return true, if the <see cref="KeyExpirationTime"/> which - at evaluation time - applies to the key of the
	/// given component has passed.
	/// </summary>
	/// <param name="component">certificate component</param>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>true if the component's key is expired at evaluation time</returns>
	/// <remarks>
	/// RFC 9580, section 5.2.3.13 counts the validity period from the creation time of the key the carrying
	/// self-signature is made on: the primary key for a direct-key or certification self-signature, the subkey
	/// for a Subkey Binding signature. A subkey therefore never inherits the primary key's validity period -
	/// re-basing it on the subkey's own creation time would move the expiration date - and
	/// <see cref="OpenPgpCertificate.OpenPgpCertificateComponent.GetApplyingSubpacket"/> accordingly does not let a
	/// <see cref="KeyExpirationTime"/> shadow down onto a subkey. The primary key's expiration is instead applied to
	/// the whole certificate by <c>isBoundBy(OpenPGPCertificateComponent, OpenPGPComponentKey, Date)</c>,
	/// which is also what GnuPG and Sequoia do: an expired primary key can no longer certify, so the subkeys it
	/// bound cease to be usable with it.
	/// </remarks>
	private bool IsExpired(OpenPgpCertificate.OpenPgpCertificateComponent component, Date evaluationTime) {
		OpenPgpSignature.OpenPgpSignatureSubpacket keyExpiration = component.GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.KeyExpireTime);
		if (keyExpiration == null) {
			return false;
		}
		KeyExpirationTime kexp = (KeyExpirationTime)keyExpiration.Subpacket;
		if (kexp.Time == 0) {
			// Key does not expire.
			return false;
		}
		OpenPgpCertificate.OpenPgpComponentKey key = component.KeyComponent;
		return (new Date(1000 * kexp.Time + key.CreationTime.GetTime())).Before(evaluationTime);
	}

	/// <summary>
	/// Return true, if RFC 9580 requires the primary key of this certificate to carry a valid Direct Key
	/// self-signature before any of its components may be used (section 5.2.3.10). This is the case for
	/// version 6 keys.
	/// </summary>
	/// <returns>true if a Direct Key self-signature is mandatory for this certificate</returns>
	private bool RequiresDirectKeySignature() {
		return PrimaryKey.Version == PublicKeyPacket.Version6;
	}

	/// <summary>
	/// Return true, if the primary key carries a Direct Key self-signature which is - at evaluation time -
	/// both effective and cryptographically valid.
	/// A Direct Key revocation does not satisfy this, since it is not a certification.
	/// </summary>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>true if a valid Direct Key self-signature is present at evaluation time</returns>
	private bool HasValidDirectKeySignature(Date evaluationTime) {
		OpenPgpCertificate.OpenPgpSignatureChain directKeyChain = GetSelfSignatureChainsFor(PrimaryKey).GetCertificationAt(evaluationTime);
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

	/// <summary>Return a <c>List</c> containing all currently marked, valid encryption keys.</summary>
	/// <value>encryption keys</value>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> EncryptionKeys {
		get {
			return GetEncryptionKeys(new Date());
		}
	}

	/// <summary>Return a list of all keys that are - at evaluation time - valid encryption keys.</summary>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>encryption keys</returns>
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

	/// <summary>
	/// Return a list of all keys that are - at evaluation time - valid encryption keys and carry any of the given
	/// key flags.
	///
	/// Note: To get all keys that have EITHER flag A or B, call
	/// </summary>
	/// <param name="evaluationTime">evaluation time</param>
	/// <param name="keyFlags">key flags</param>
	/// <returns>keys with the given flags</returns>
	/// <seealso cref="KeyFlags"/>
	/// <remarks>
	/// <code>getEncryptionKeys(evalTime, A, B)</code>.
	/// To instead get all keys that have BOTH flags A AND B, call <code>getEncryptionKeys(evalTime, A | B)</code>.
	/// </remarks>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetEncryptionKeys(Date evaluationTime, params int[] keyFlags) {
		return FilterKeys(evaluationTime, new IKeyFilter_3(this, keyFlags));
	}

	/// <summary>Return a <c>List</c> containing all currently valid marked signing keys.</summary>
	/// <value>list of signing keys</value>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> SigningKeys {
		get {
			return GetSigningKeys(new Date());
		}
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

	/// <summary>Return a list of all keys that - at evaluation time - are validly marked as signing keys.</summary>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>list of signing keys</returns>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetSigningKeys(Date evaluationTime) {
		return FilterKeys(evaluationTime, new IKeyFilter_4(this));
	}

	/// <summary>Return a <c>List</c> containing all currently valid marked certification keys.</summary>
	/// <value>list of certification keys</value>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> CertificationKeys {
		get {
			return GetCertificationKeys(new Date());
		}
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

	/// <summary>
	/// Return a list of all keys that - at evaluation time - are validly marked as certification keys.
	/// </summary>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>list of certification keys</returns>
	public virtual List<OpenPgpCertificate.OpenPgpComponentKey> GetCertificationKeys(Date evaluationTime) {
		return FilterKeys(evaluationTime, new IKeyFilter_5(this));
	}

	internal sealed class Comparator_6 : Comparator<OpenPgpCertificate.OpenPgpSignatureChain> {
		internal Comparator_6(OpenPgpCertificate outer_) {
			this.outer_ = outer_;
		}

		public int Compare(OpenPgpCertificate.OpenPgpSignatureChain o1, OpenPgpCertificate.OpenPgpSignatureChain o2) {
			// Reverse comparison for descending order (mimics .reversed())
			return o2.Since.CompareTo(o1.Since);
		}

		internal readonly OpenPgpCertificate outer_;
	}

	/// <summary>
	/// Return <see cref="OpenPgpCertificate.OpenPgpSignatureChains"/> that contain preference information.
	/// </summary>
	/// <returns>signature chain containing certificate-wide preferences (typically DK signature)</returns>
	private OpenPgpCertificate.OpenPgpSignatureChain GetPreferenceSignature(Date evaluationTime) {
		OpenPgpCertificate.OpenPgpSignatureChain directKeyBinding = PrimaryKey.SelfSignatureChains.KeySignatures().GetCertificationAt(evaluationTime);
		if (directKeyBinding != null) {
			return directKeyBinding;
		}
		List<OpenPgpCertificate.OpenPgpSignatureChain> uidBindings = new ArrayList<OpenPgpCertificate.OpenPgpSignatureChain>();
		for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = PrimaryKey.UserIDs.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpSignatureChain uidBinding = GetSelfSignatureChainsFor(it.Next()).GetCertificationAt(evaluationTime);
			if (uidBinding != null) {
				uidBindings.Add(uidBinding);
			}
		}
		//uidBindings.sort(Comparator.comparing(OpenPGPSignatureChain::getSince).reversed());
		uidBindings.Sort(new Comparator_6(this));
		for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = uidBindings.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpSignatureChain binding = it.Next();
			PgpSignature sig = binding.Signature.Signature;
			if (sig.HashedSubPackets != null && sig.HashedSubPackets.IsPrimaryUserId) {
				return binding;
			}
		}
		return uidBindings.IsEmpty() ? null : uidBindings.Get(0);
	}

	/// <summary>
	/// Return all identities (<see cref="OpenPgpCertificate.OpenPgpUserId">User IDs</see>, <see cref="OpenPgpCertificate.OpenPgpUserAttribute">User Attributes</see>
	/// of the certificate.
	/// </summary>
	/// <value>identities</value>
	public virtual List<OpenPgpCertificate.OpenPgpIdentityComponent> Identities {
		get {
			return new ArrayList<OpenPgpCertificate.OpenPgpIdentityComponent>(primaryKey.identityComponents);
		}
	}

	/// <summary>
	/// Return the current primary <see cref="OpenPgpCertificate.OpenPgpUserId"/> of the certificate.
	/// </summary>
	/// <value>primary user id</value>
	public virtual OpenPgpCertificate.OpenPgpUserId PrimaryUserId {
		get {
			return GetPrimaryUserId(new Date());
		}
	}

	/// <summary>
	/// Return the <see cref="OpenPgpCertificate.OpenPgpUserId"/> that is considered primary at the given evaluation time.
	/// </summary>
	/// <param name="evaluationTime">evaluation time</param>
	/// <returns>primary user-id at evaluation time</returns>
	public virtual OpenPgpCertificate.OpenPgpUserId GetPrimaryUserId(Date evaluationTime) {
		return primaryKey.GetExplicitOrImplicitPrimaryUserId(evaluationTime);
	}

	/// <summary>
	/// Return the <see cref="OpenPgpCertificate.OpenPgpUserId"/> object matching the given user-id <c>String</c>.
	/// </summary>
	/// <param name="userId">user-id</param>
	/// <returns>user-id</returns>
	public virtual OpenPgpCertificate.OpenPgpUserId GetUserId(string userId) {
		for (Iterator<object> it = primaryKey.UserIDs.Iterator(); it.HasNext(); ) {
			OpenPgpCertificate.OpenPgpUserId uid = (OpenPgpCertificate.OpenPgpUserId)(object)it.Next();
			if (uid.UserId.Equals(userId)) {
				return uid;
			}
		}
		return null;
	}

	/// <summary>Return the time at which the certificate expires.</summary>
	/// <value>expiration time of the certificate</value>
	public virtual Date ExpirationTime {
		get {
			return GetExpirationTime(new Date());
		}
	}

	/// <summary>
	/// Return the time at which the certificate is expected to expire, considering the given evaluation time.
	/// </summary>
	/// <param name="evaluationTime">reference time</param>
	/// <returns>expiration time at evaluation time</returns>
	public virtual Date GetExpirationTime(Date evaluationTime) {
		return PrimaryKey.GetKeyExpirationDateAt(evaluationTime);
	}

	/// <summary>
	/// Return a list containing all third-party issued key signatures on the primary key (delegations
	/// and revocations).
	/// Note: This list DOES NOT contain third-party certifications over user-ids.
	/// </summary>
	/// <value>third-party key signatures</value>
	public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> AllThirdPartyKeySignatures {
		get {
			List<OpenPgpCertificate.OpenPgpComponentSignature> signatures = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			signatures.AddAll(PrimaryKey.ThirdPartyCertifications);
			signatures.AddAll(PrimaryKey.ThirdPartyRevocations);
			return signatures;
		}
	}

	/// <summary>
	/// Return all <see cref="OpenPgpCertificate.OpenPgpSignatureChains"/> that represent delegations by the given
	/// third-party <see cref="OpenPgpCertificate"/> on this certificates primary key.
	/// A delegation is a signature of type <see cref="PgpSignature.DirectKey"/>, which represents a
	/// delegation of trust and can be used to mark the certificate as a trusted introducer.
	/// Each delegation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the delegation
	/// is the leaf link prepended by the binding signature chain of the issuing third-party
	/// certificate component at delegation signature creation time.
	/// </summary>
	/// <param name="thirdPartyCertificate">third-party certificate which issued the delegation signatures</param>
	/// <returns>
	/// full signature chains of all delegations by the third-party certificate over this
	/// certificate
	/// </returns>
	public virtual OpenPgpCertificate.OpenPgpSignatureChains GetDelegationsBy(OpenPgpCertificate thirdPartyCertificate) {
		return PrimaryKey.GetThirdPartySignatureChainsBy(thirdPartyCertificate).Certifications;
	}

	/// <summary>
	/// Return an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> from the given 3rd-party certificate to this certificate,
	/// which represents a delegation of trust.
	/// The delegation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the delegation
	/// is the leaf link prepended by the binding signature chain of the issuing third-party
	/// certificate component at delegation signature creation time.
	/// If no delegation signature is found, return null.
	/// </summary>
	/// <param name="thirdPartyCertificate"><see cref="OpenPgpCertificate"/> of a 3rd party.</param>
	/// <returns>full signature chain of the latest delegation issued by the 3rd-party certificate</returns>
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetDelegationBy(OpenPgpCertificate thirdPartyCertificate) {
		return GetDelegationBy(thirdPartyCertificate, new Date());
	}

	/// <summary>
	/// Return an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> from the given 3rd-party certificate to this certificate,
	/// which represents a delegation of trust at evaluation time.
	/// The delegation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the delegation
	/// is the leaf link prepended by the binding signature chain of the issuing third-party
	/// certificate component at delegation signature creation time.
	/// If no delegation signature is found, return null.
	/// </summary>
	/// <param name="thirdPartyCertificate"><see cref="OpenPgpCertificate"/> of a 3rd party.</param>
	/// <param name="evaluationTime">reference time</param>
	/// <returns>
	/// full signature chain of the (at evaluation time) latest delegation issued by the
	/// 3rd-party certificate
	/// </returns>
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetDelegationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
		return GetDelegationsBy(thirdPartyCertificate).GetCertificationAt(evaluationTime);
	}

	/// <summary>
	/// Return all <see cref="OpenPgpCertificate.OpenPgpSignatureChains"/> that represent revocations of delegations by the given
	/// third-party <see cref="OpenPgpCertificate"/> on this certificates primary key.
	/// A delegation revocation is a signature of type <see cref="PgpSignature.KeyRevocation"/>, which revokes an earlier
	/// delegation of trust.
	/// Each revocation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the revocation
	/// is the leaf link prepended by the binding signature chain of the issuing third-party
	/// certificate component at revocation signature creation time.
	/// </summary>
	/// <param name="thirdPartyCertificate">third-party certificate which issued the revocation signatures</param>
	/// <returns>
	/// full signature chains for all revocations by the third-party certificate over this
	/// certificate
	/// </returns>
	public virtual OpenPgpCertificate.OpenPgpSignatureChains GetRevocationsBy(OpenPgpCertificate thirdPartyCertificate) {
		return PrimaryKey.GetThirdPartySignatureChainsBy(thirdPartyCertificate).Revocations;
	}

	/// <summary>
	/// Return an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> from the given 3rd-party certificate to this certificate,
	/// which represents a revocation of trust.
	/// The revocation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the revocation
	/// is the leaf link prepended by the binding signature chain of the issuing third-party
	/// certificate component at revocation signature creation time.
	/// </summary>
	/// <param name="thirdPartyCertificate"><see cref="OpenPgpCertificate"/> of a 3rd party.</param>
	/// <returns>
	/// full signature chain containing the latest revocation issued by the 3rd party
	/// certificate
	/// </returns>
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate) {
		return GetRevocationBy(thirdPartyCertificate, new Date());
	}

	/// <summary>
	/// Return an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> from the given 3rd-party certificate to this certificate,
	/// which (at evaluation time) represents a revocation of trust.
	/// The revocation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the revocation
	/// is the leaf link prepended by the binding signature chain of the issuing third-party
	/// certificate component at revocation signature creation time.
	/// </summary>
	/// <param name="thirdPartyCertificate"><see cref="OpenPgpCertificate"/> of a 3rd party.</param>
	/// <param name="evaluationTime">reference time</param>
	/// <returns>
	/// full signature chain containing the (at evaluation time) latest revocation issued
	/// by the 3rd party certificate
	/// </returns>
	public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
		return GetRevocationsBy(thirdPartyCertificate).GetRevocationAt(evaluationTime);
	}

	/// <summary>
	/// Component on an OpenPGP certificate.
	/// Components can either be <see cref="OpenPgpCertificate.OpenPgpComponentKey">keys</see> or <see cref="OpenPgpCertificate.OpenPgpIdentityComponent">identities</see>.
	/// </summary>
	public abstract partial class OpenPgpCertificateComponent {
		internal readonly OpenPgpCertificate certificate;

		public OpenPgpCertificateComponent(OpenPgpCertificate certificate) {
			this.certificate = certificate;
		}

		/// <summary>Return this components <see cref="OpenPgpCertificate"/>.</summary>
		/// <value>certificate</value>
		public virtual OpenPgpCertificate Certificate {
			get {
				return certificate;
			}
		}

		/// <summary>Return a detailed String representation of this component.</summary>
		/// <returns>detailed String representation</returns>
		public abstract string ToDetailString();

		/// <summary>Return true, if the component is currently validly bound to the certificate.</summary>
		/// <value>true if bound</value>
		public virtual bool IsBound {
			get {
				return IsBoundAt(new Date());
			}
		}

		/// <summary>Return true, if this component is - at evaluation time - properly bound to its certificate.</summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>true if bound, false otherwise</returns>
		public virtual bool IsBoundAt(Date evaluationTime) {
			return Certificate.IsBound(this, evaluationTime);
		}

		/// <summary>Return all <see cref="OpenPgpCertificate.OpenPgpSignatureChains"/> that bind this component.</summary>
		/// <value>signature chains</value>
		public virtual OpenPgpCertificate.OpenPgpSignatureChains SignatureChains {
			get {
				OpenPgpCertificate.OpenPgpSignatureChains chains = Certificate.GetAllSignatureChainsFor(this);
				if (PublicComponent is OpenPgpCertificate.OpenPgpPrimaryKey) {
					OpenPgpCertificate.OpenPgpPrimaryKey pk = (OpenPgpCertificate.OpenPgpPrimaryKey)PublicComponent;
					if (!pk.UserIDs.IsEmpty()) {
						chains.AddAll(Certificate.GetAllSignatureChainsFor(pk.UserIDs.Get(0)));
					}
				}
				return chains;
			}
		}

		/// <summary>Return all self-signature chains on components of this certificate.</summary>
		/// <value>self-signature chains</value>
		protected internal virtual OpenPgpCertificate.OpenPgpSignatureChains SelfSignatureChains {
			get {
				return SignatureChains.FromOrigin(Certificate.PrimaryKey);
			}
		}

		/// <summary>
		/// Return all third-party signature chains originating from the given certificate on this certificate.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <returns>
		/// all signature chains over this component which originate at the given third-party certificate.
		/// </returns>
		protected internal virtual OpenPgpCertificate.OpenPgpSignatureChains GetThirdPartySignatureChainsBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetMergedDanglingExternalSignatureChainEndsFrom(thirdPartyCertificate);
		}

		/// <summary>Return the latest self-signature certification binding this component.</summary>
		/// <value>latest component certification signature</value>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature Certification {
			get {
				return GetCertification(new Date());
			}
		}

		/// <summary>Return the (at evaluation time) latest self certification signature binding this component.</summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>latest component certification signature</returns>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetCertification(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain certification = SelfSignatureChains.GetCertificationAt(evaluationTime);
			if (certification != null) {
				return certification.Signature;
			}
			return null;
		}

		/// <summary>Return the latest revocation signature on this component.</summary>
		/// <value>latest revocation</value>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature Revocation {
			get {
				return GetRevocation(new Date());
			}
		}

		/// <summary>Return the (at evaluation time) latest self revocation signature revoking this component.</summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>latest component revocation signature</returns>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain revocation = SelfSignatureChains.GetRevocationAt(evaluationTime);
			if (revocation != null) {
				return revocation.Signature;
			}
			return null;
		}

		/// <summary>
		/// Return a list of all third-party-issued certifying
		/// <see cref="OpenPgpCertificate.OpenPgpComponentSignature">OpenPGPComponentSignatures</see> on this component.
		/// </summary>
		/// <value>all third-party issued certification signatures on this component.</value>
		public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> ThirdPartyCertifications {
			get {
				OpenPgpCertificate.OpenPgpSignatureChains allChains = SignatureChains;
				List<OpenPgpCertificate.OpenPgpComponentSignature> thirdPartyCertifications = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
				foreach (OpenPgpCertificate.OpenPgpSignatureChain chain in allChains) {
					if (chain.IsCertification && chain.RootLinkIssuer == null) {
						thirdPartyCertifications.Add(chain.Signature);
					}
				}
				return thirdPartyCertifications;
			}
		}

		/// <summary>
		/// Return a list of all third-party-issued revoking
		/// <see cref="OpenPgpCertificate.OpenPgpComponentSignature">OpenPGPComponentSignatures</see> on this component.
		/// </summary>
		/// <value>all third-party issued revocation signatures on this component.</value>
		public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> ThirdPartyRevocations {
			get {
				OpenPgpCertificate.OpenPgpSignatureChains allChains = SignatureChains;
				List<OpenPgpCertificate.OpenPgpComponentSignature> thirdPartyRevocations = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
				foreach (OpenPgpCertificate.OpenPgpSignatureChain chain in allChains) {
					if (chain.IsRevocation && chain.RootLinkIssuer == null) {
						thirdPartyRevocations.Add(chain.Signature);
					}
				}
				return thirdPartyRevocations;
			}
		}

		/// <summary>
		/// Return the latest self-signature on the component.
		/// That might either be a certification signature, or a revocation.
		/// </summary>
		/// <value>latest self signature</value>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature LatestSelfSignature {
			get {
				return GetLatestSelfSignature(new Date());
			}
		}

		/// <summary>
		/// Return the (at evaluation time) latest self-signature on the component.
		/// That might either be a certification signature, or a revocation.
		/// </summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>latest self signature</returns>
		public abstract OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime);

		/// <summary>
		/// Return the public <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/> that belongs to this component.
		/// For public components (pubkeys, identities...), that's simply this, while secret components
		/// return their corresponding public component.
		/// This is used to properly map secret key and public key components in <c>Maps</c> that use
		/// <see cref="OpenPgpCertificate.OpenPgpCertificateComponent">components</see> as map keys.
		/// </summary>
		/// <value>public certificate component</value>
		protected internal virtual OpenPgpCertificate.OpenPgpCertificateComponent PublicComponent {
			get {
				return this;
			}
		}

		/// <summary>
		/// Return the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> belonging to this <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/>.
		/// If this <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/> is an instance of <see cref="OpenPgpCertificate.OpenPgpComponentKey"/>,
		/// the method simply returns
		/// </summary>
		/// <value>
		/// <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> of this <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/>.
		/// </value>
		/// <remarks>
		/// <code>this</code>.
		/// If instead, the <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/> is an <see cref="OpenPgpCertificate.OpenPgpIdentityComponent"/>,
		/// the primary key it is bound to is returned.
		/// </remarks>
		protected internal abstract OpenPgpCertificate.OpenPgpComponentKey KeyComponent { get; }

		/// <summary>Return the <see cref="KeyFlags"/> signature subpacket that currently applies to the key.</summary>
		/// <value>key flags subpacket</value>
		public virtual KeyFlags KeyFlags {
			get {
				return GetKeyFlags(new Date());
			}
		}

		/// <summary>
		/// Return the <see cref="KeyFlags"/> signature subpacket that - at evaluation time - applies to the key.
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>key flags subpacket</returns>
		public virtual KeyFlags GetKeyFlags(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.KeyFlags);
			if (subpacket != null) {
				return (KeyFlags)subpacket.Subpacket;
			}
			return null;
		}

		/// <summary>Return</summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <param name="flags">key flags (see <see cref="KeyFlags"/> for possible values)</param>
		/// <returns>true if the key has ANY of the provided flags</returns>
		/// <remarks>
		/// <code>true</code>, if the key has any of the given key flags.
		/// <para>
		/// Note: To check if the key has EITHER flag A or B, call <code>hasKeyFlags(evalTime, A, B)</code>.
		/// To instead check, if the key has BOTH flags A AND B, call <code>hasKeyFlags(evalTime, A | B)</code>.</para>
		/// </remarks>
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

		/// <summary>Return the <see cref="Features"/> signature subpacket that currently applies to the key.</summary>
		/// <value>feature signature subpacket</value>
		public virtual Features Features {
			get {
				return GetFeatures(new Date());
			}
		}

		/// <summary>
		/// Return the <see cref="Features"/> signature subpacket that - at evaluation time - applies to the key.
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>features subpacket</returns>
		public virtual Features GetFeatures(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.Features);
			if (subpacket != null) {
				return (Features)subpacket.Subpacket;
			}
			return null;
		}

		/// <summary>
		/// Return the <see cref="PreferredAeadCiphersuites"/> that apply to this (sub-)key.
		/// Note: This refers to AEAD preferences as defined in rfc9580, NOT LibrePGP AEAD algorithms.
		/// </summary>
		/// <value>AEAD algorithm preferences</value>
		public virtual PreferredAeadCiphersuites AEADCipherSuitePreferences {
			get {
				return GetAEADCipherSuitePreferences(new Date());
			}
		}

		/// <summary>
		/// Return the <see cref="PreferredAeadCiphersuites"/> that - at evaluation time - apply to this (sub-)key.
		/// Note: This refers to AEAD preferences as defined in rfc9580, NOT LibrePGP AEAD algorithms.
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>AEAD algorithm preferences at evaluation time</returns>
		public virtual PreferredAeadCiphersuites GetAEADCipherSuitePreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PreferredAeadAlgorithms);
			if (subpacket != null) {
				return (PreferredAeadCiphersuites)subpacket.Subpacket;
			}
			return null;
		}

		/// <summary>Return the current symmetric encryption algorithm preferences of this (sub-)key.</summary>
		/// <value>current preferred symmetric-key algorithm preferences</value>
		public virtual PreferredAlgorithms SymmetricCipherPreferences {
			get {
				return GetSymmetricCipherPreferences(new Date());
			}
		}

		/// <summary>Return the symmetric encryption algorithm preferences of this (sub-)key at evaluation time.</summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>current preferred symmetric-key algorithm preferences</returns>
		public virtual PreferredAlgorithms GetSymmetricCipherPreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PreferredSymAlgs);
			if (subpacket != null) {
				return (PreferredAlgorithms)subpacket.Subpacket;
			}
			return null;
		}

		/// <summary>Return the current signature hash algorithm preferences of this (sub-)key.</summary>
		/// <value>hash algorithm preferences</value>
		public virtual PreferredAlgorithms HashAlgorithmPreferences {
			get {
				return GetHashAlgorithmPreferences(new Date());
			}
		}

		/// <summary>Return the signature hash algorithm preferences of this (sub-)key at evaluation time.</summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>hash algorithm preferences</returns>
		public virtual PreferredAlgorithms GetHashAlgorithmPreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PreferredHashAlgs);
			if (subpacket != null) {
				return (PreferredAlgorithms)subpacket.Subpacket;
			}
			return null;
		}

		/// <summary>Return the compression algorithm preferences of this (sub-)key.</summary>
		/// <value>compression algorithm preferences</value>
		public virtual PreferredAlgorithms CompressionAlgorithmPreferences {
			get {
				return GetCompressionAlgorithmPreferences(new Date());
			}
		}

		/// <summary>Return the compression algorithm preferences of this (sub-)key at evaluation time.</summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>compression algorithm preferences</returns>
		public virtual PreferredAlgorithms GetCompressionAlgorithmPreferences(Date evaluationTime) {
			OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PreferredCompAlgs);
			if (subpacket != null) {
				return (PreferredAlgorithms)subpacket.Subpacket;
			}
			return null;
		}

		/// <summary>Return the <c>Date</c>, at which the key expires.</summary>
		/// <value>key expiration time</value>
		public virtual Date KeyExpirationDate {
			get {
				return GetKeyExpirationDateAt(new Date());
			}
		}

		/// <summary>Return the <c>Date</c>, at which the key - at evaluation time - expires.</summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>key expiration time</returns>
		public virtual Date GetKeyExpirationDateAt(Date evaluationTime) {
			// Derive key expiration only from a cryptographically valid self-signature /
			// binding, not merely the most recent packet present: an attacker can append
			// an unverified binding signature advertising "never expires" (KeyExpirationTime
			// = 0), and selecting the latest *effective* chain without verifying it - as
			// getLatestSelfSignature() does - would trust that packet.
			OpenPgpCertificate.OpenPgpSignatureChains effective = SelfSignatureChains.GetChainsAt(evaluationTime);
			for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = effective.chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (!chain.IsCertification) {
					continue;
				}
				try {
					if (chain.IsValid()) {
						return chain.Signature.KeyExpirationTime;
					}
				}
				catch (PgpSignatureException e) {
					// signature could not be verified (e.g. missing issuer) - skip it
				}
			}
			return null;
		}

		/// <summary>
		/// Return the <see cref="SignatureSubpacket"/> instance of the given subpacketType, which currently applies to
		/// the key. Since subpackets from the Direct-Key signature apply to all subkeys of a certificate,
		/// this method first inspects the signature that immediately applies to this key (e.g. a subkey-binding
		/// signature), and - if the queried subpacket is found in there, returns that instance.
		/// Otherwise, indirectly applying signatures (e.g. Direct-Key signatures) are queried.
		/// That way, preferences from the direct-key signature are considered, but per-key overwrites take precedence.
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <param name="subpacketType">subpacket type that is being searched for</param>
		/// <returns>subpacket from directly or indirectly applying signature</returns>
		/// <seealso href="https://openpgp.dev/book/adv/verification.html#attribute-shadowing"/>
		protected internal virtual OpenPgpSignature.OpenPgpSignatureSubpacket GetApplyingSubpacket(Date evaluationTime, int subpacketType) {
			OpenPgpCertificate.OpenPgpSignatureChain binding = SelfSignatureChains.GetCertificationAt(evaluationTime);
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
			OpenPgpCertificate.OpenPgpComponentSignature keySignature = binding.Signature;
			PgpSignatureSubpacketVector hashedSubpackets = keySignature.Signature.HashedSubPackets;
			if (hashedSubpackets == null || !hashedSubpackets.HasSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(subpacketType))) {
				if (subpacketType == ISignatureSubpacketTags.KeyFlags && PublicComponent is OpenPgpCertificate.OpenPgpSubkey) {
					// Key Flags apply to the key their signature refers to (RFC9580, section 5.2.3.29) - not inherited
					return null;
				}
				if (subpacketType == ISignatureSubpacketTags.KeyExpireTime && PublicComponent is OpenPgpCertificate.OpenPgpSubkey) {
					// Key Expiration Time is counted from the creation time of the key it is on (RFC9580, section 5.2.3.13) - not inherited
					return null;
				}
				// If the subkey binding signature doesn't carry the desired subpacket,
				//  check direct-key or primary uid sig instead
				OpenPgpCertificate.OpenPgpSignatureChain preferenceBinding = Certificate.GetPreferenceSignature(evaluationTime);
				if (preferenceBinding == null) {
					// No direct-key / primary uid sig found -> No subpacket
					return null;
				}
				keySignature = preferenceBinding.Signature;
				hashedSubpackets = keySignature.Signature.HashedSubPackets;
			}
			// else -> attribute from DK sig is shadowed by SB sig
			// Extract subpacket from hashed area
			SignatureSubpacket subpacket = hashedSubpackets.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(subpacketType));
			if (subpacket == null) {
				return null;
			}
			return OpenPgpSignature.OpenPgpSignatureSubpacket.Hashed(subpacket, keySignature);
		}

		/// <summary>
		/// Find all third-party <see cref="OpenPgpCertificate.OpenPgpComponentSignature">component signatures</see> on this component, which
		/// were issued by the given third-party certificate. Find the <see cref="OpenPgpCertificate.OpenPgpSignatureChains"/> binding the
		/// issuing component key and append the third-party signatures as leaf links. Return all such chains.
		/// This is a utility method for third-party signature chain evaluation.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <returns>dangling external signatures with issuer signature chains prepended</returns>
		protected virtual OpenPgpCertificate.OpenPgpSignatureChains GetMergedDanglingExternalSignatureChainEndsFrom(OpenPgpCertificate thirdPartyCertificate) {
			OpenPgpCertificate.OpenPgpSignatureChains chainsBy = new OpenPgpCertificate.OpenPgpSignatureChains(this);
			OpenPgpCertificate.OpenPgpSignatureChains allChains = Certificate.GetAllSignatureChainsFor(this);
			for (Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = allChains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain.Link rootLink = it.Next().RootLink;
				for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> thirdPartyKeys = thirdPartyCertificate.Keys.Iterator(); thirdPartyKeys.HasNext(); ) {
					OpenPgpCertificate.OpenPgpComponentKey issuerKey = thirdPartyKeys.Next();
					if (KeyIdentifier.Matches(rootLink.Signature.KeyIdentifiers, issuerKey.KeyIdentifier, true) && MayHaveIssued(issuerKey, rootLink.Signature)) {
						OpenPgpCertificate.OpenPgpSignatureChain externalChain = issuerKey.SelfSignatureChains.GetChainAt(rootLink.Signature.CreationTime);
						if (externalChain == null) {
							// issuing key not validly bound at signature creation time
							continue;
						}
						externalChain = externalChain.Plus(new OpenPgpCertificate.OpenPgpComponentSignature(rootLink.signature.Signature, issuerKey, this));
						chainsBy.Add(externalChain);
					}
				}
			}
			return chainsBy;
		}

		/// <summary>
		/// Return true if the given component key of a third-party certificate is permitted to have
		/// issued the given signature over a component of this certificate.
		/// </summary>
		/// <param name="issuerKey">component key of the third-party certificate matching the signature's issuer</param>
		/// <param name="signature">third-party signature over a component of this certificate</param>
		/// <returns>true if the signature may be attributed to the third-party certificate</returns>
		/// <remarks>
		/// <para>
		/// A key identifier only says which component key made a signature, not whether that
		/// component was granted the authority to make it. RFC 9580 Section 5.2.3.29 gives the
		/// certification flag (<see cref="KeyFlags.CertifyOther"/>, "This key may be used to certify
		/// other keys") separately from the data-signing flag (<see cref="KeyFlags.SignData"/>), which
		/// is what lets a certificate keep an offline certification primary key alongside online
		/// subkeys. Honouring a third-party certification or trust delegation from a subkey that
		/// was never granted the certification flag would hand that subkey the primary key's
		/// authority to bind identities and delegate introducer trust, so such a signature is not
		/// treated as issued by the certificate at all.
		/// </para><para>
		/// A primary key is accepted whatever its key flags say: it is certification-capable by
		/// construction - it binds the certificate's own user-ids and subkeys - and certificates
		/// that carry no key flags subpacket at all are common, where
		/// <see cref="OpenPgpCertificate.OpenPgpComponentKey.IsCertificationKey"/> answers false for want of a
		/// subpacket to read rather than because authority was withheld.
		/// </para><para>
		/// Revocations are deliberately outside this rule: declining to honour a third-party
		/// revocation keeps trust alive rather than withdrawing it, which is the more dangerous way
		/// to be wrong.</para>
		/// </remarks>
		internal bool MayHaveIssued(OpenPgpCertificate.OpenPgpComponentKey issuerKey, OpenPgpCertificate.OpenPgpComponentSignature signature) {
			if (issuerKey.IsPrimaryKey || signature.IsRevocation) {
				return true;
			}
			return issuerKey.IsCertificationKey(signature.CreationTime);
		}
	}

	/// <summary>
	/// OpenPGP Signature made over some <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/> on a <see cref="OpenPgpCertificate"/>.
	/// </summary>
	public partial class OpenPgpComponentSignature : OpenPgpSignature {
		internal readonly OpenPgpCertificate.OpenPgpCertificateComponent target;

		/// <summary>Component signature.</summary>
		/// <param name="signature">signature</param>
		/// <param name="issuer">
		/// key that issued the signature.
		///                  Is nullable (e.g. for 3rd party sigs where the certificate is not available).
		/// </param>
		/// <param name="target">signed certificate component</param>
		public OpenPgpComponentSignature(PgpSignature signature, OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpCertificateComponent target) : base(signature, issuer) {
			this.target = target;
		}

		/// <summary>Return the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> that issued this signature.</summary>
		/// <value>issuer</value>
		public virtual OpenPgpCertificate.OpenPgpComponentKey IssuerComponent {
			get {
				return Issuer;
			}
		}

		/// <summary>
		/// Return the <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/> that this signature was calculated over.
		/// </summary>
		/// <value>target</value>
		public virtual OpenPgpCertificate.OpenPgpCertificateComponent TargetComponent {
			get {
				return target;
			}
		}

		/// <summary>
		/// Return the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> that this signature is calculated over.
		/// Contrary to <see cref="OpenPgpCertificate.OpenPgpComponentSignature.TargetComponent"/>, which returns the actual target, this method returns the
		/// <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> "closest" to the target.
		/// For a subkey-binding signature, this is the target subkey, while for an identity-binding signature
		/// (binding for a user-id or attribute) the return value is the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> which
		/// carries the identity.
		/// </summary>
		/// <value>target key component of the signature</value>
		public virtual OpenPgpCertificate.OpenPgpComponentKey TargetKeyComponent {
			get {
				if (TargetComponent is OpenPgpCertificate.OpenPgpIdentityComponent) {
					// Identity signatures indirectly authenticate the primary key
					return ((OpenPgpCertificate.OpenPgpIdentityComponent)TargetComponent).PrimaryKey;
				}
				if (TargetComponent is OpenPgpCertificate.OpenPgpComponentKey) {
					// Key signatures authenticate the target key
					return (OpenPgpCertificate.OpenPgpComponentKey)TargetComponent;
				}
				throw new System.ArgumentException("Unknown target type.");
			}
		}

		/// <summary>Return the key expiration time stored in the signature.</summary>
		/// <value>key expiration time</value>
		public virtual Date KeyExpirationTime {
			get {
				PgpSignatureSubpacketVector hashed = signature.HashedSubPackets;
				if (hashed == null) {
					// v3 sigs have no expiration
					return null;
				}
				long exp = hashed.KeyExpirationTime;
				if (exp < 0) {
					throw new Org.BouncyCastle.Sharpen.RuntimeException("Negative key expiration time");
				}
				if (exp == 0L) {
					// Explicit or implicit no expiration
					return null;
				}
				return new Date(TargetKeyComponent.CreationTime.GetTime() + 1000 * exp);
			}
		}

		/// <summary>Verify this signature.</summary>
		/// <exception cref="PgpSignatureException">if the signature cannot be verified successfully</exception>
		public virtual void Verify() {
			Verify(IssuerCertificate.implementation);
		}

		/// <summary>Verify this signature.</summary>
		/// <param name="implementation">OpenPGP implementation</param>
		/// <exception cref="PgpSignatureException">if the signature cannot be verified successfully</exception>
		public virtual void Verify(OpenPgpImplementation implementation) {
			Verify(implementation.PgpContentVerifierBuilderProvider(), implementation.Policy());
		}

		/// <summary>Verify this signature.</summary>
		/// <param name="contentVerifierBuilderProvider">provider for verifiers</param>
		/// <param name="policy">algorithm policy</param>
		/// <exception cref="PgpSignatureException">if the signature cannot be verified successfully</exception>
		public virtual void Verify(IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider, IOpenPgpPolicy policy) {
			if (issuer == null) {
				// No issuer available
				throw new MissingIssuerCertException(this, "Issuer certificate unavailable.");
			}
			Sanitize(issuer, policy);
			// Direct-Key signature
			if (signature.SignatureType == PgpSignature.DirectKey || signature.SignatureType == PgpSignature.KeyRevocation) {
				VerifyKeySignature(issuer, target.KeyComponent, contentVerifierBuilderProvider);
			}
			else if (signature.SignatureType == PgpSignature.SubkeyBinding) {
				// For signing-capable subkeys, check the embedded primary key binding signature
				VerifyEmbeddedPrimaryKeyBinding(contentVerifierBuilderProvider, policy, CreationTime);
				// Binding signature MUST NOT predate the subkey itself
				if (((OpenPgpCertificate.OpenPgpSubkey)target).CreationTime.After(Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime))) {
					isCorrect = false;
					throw new MalformedOpenPgpSignatureException(this, "Subkey binding signature predates subkey creation time.");
				}
				VerifyKeySignature(issuer, (OpenPgpCertificate.OpenPgpSubkey)target, contentVerifierBuilderProvider);
			}
			else if (signature.SignatureType == PgpSignature.SubkeyRevocation) {
				// Binding signature MUST NOT predate the subkey itself
				if (((OpenPgpCertificate.OpenPgpSubkey)target).CreationTime.After(Org.BouncyCastle.Sharpen.NetTypes.ToDate(signature.CreationTime))) {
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

		/// <summary>
		/// Verify a signature of type <see cref="PgpSignature.PrimaryKeyBinding"/>, which is typically embedded as
		/// <see cref="EmbeddedSignature"/> inside a signature of type
		/// <see cref="PgpSignature.SubkeyBinding"/> for a signing capable subkey.
		/// </summary>
		/// <param name="contentVerifierBuilderProvider">provider for content verifier builders</param>
		/// <param name="policy">algorithm policy</param>
		/// <param name="signatureCreationTime">creation time of the signature</param>
		/// <exception cref="PgpSignatureException">if an exception happens during signature verification</exception>
		internal void VerifyEmbeddedPrimaryKeyBinding(IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider, IOpenPgpPolicy policy, Date signatureCreationTime) {
			if (signature.HashedSubPackets == null) {
				return;
			}
			int keyFlags = signature.HashedSubPackets.KeyFlags;
			if ((keyFlags & KeyFlags.SignData) != KeyFlags.SignData) {
				// Non-signing key - no embedded primary key binding sig required
				return;
			}
			OpenPgpCertificate.OpenPgpComponentKey subkey = TargetKeyComponent;
			// Signing subkey needs embedded primary key binding signature
			List<PgpSignature> embeddedSignatures = new ArrayList<PgpSignature>();
			try {
				PgpSignatureList sigList = signature.HashedSubPackets.EmbeddedSignatures;
				AddSignatures(embeddedSignatures, sigList);
				sigList = signature.UnhashedSubPackets.EmbeddedSignatures;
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

		/// <summary>
		/// Verify a signature of type <see cref="PgpSignature.DirectKey"/>, <see cref="PgpSignature.KeyRevocation"/>,
		/// <see cref="PgpSignature.SubkeyBinding"/> or <see cref="PgpSignature.SubkeyRevocation"/>.
		/// </summary>
		/// <param name="issuer">issuing component key</param>
		/// <param name="target">targeted component key</param>
		/// <param name="contentVerifierBuilderProvider">provider for content verifier builders</param>
		/// <exception cref="PgpSignatureException">if an exception happens during signature verification</exception>
		protected virtual void VerifyKeySignature(OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpComponentKey target, IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider) {
			this.isTested = true;
			try {
				signature.Init(contentVerifierBuilderProvider, issuer.PGPPublicKey);
				if (signature.SignatureType == PgpSignature.DirectKey || signature.SignatureType == PgpSignature.KeyRevocation) {
					// Direct-Key Signature
					isCorrect = signature.VerifyCertification(target.PGPPublicKey);
				}
				else if (signature.SignatureType == PgpSignature.PrimaryKeyBinding) {
					isCorrect = signature.VerifyCertification(target.PGPPublicKey, issuer.PGPPublicKey);
				}
				else {
					// Subkey Binding Signature
					isCorrect = signature.VerifyCertification(issuer.PGPPublicKey, target.PGPPublicKey);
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

		/// <summary>
		/// Verify a certification signature over an <see cref="OpenPgpCertificate.OpenPgpUserId"/>.
		/// The signature is of type <see cref="PgpSignature.DefaultCertification"/>, <see cref="PgpSignature.NoCertification"/>,
		/// <see cref="PgpSignature.CasualCertification"/>, <see cref="PgpSignature.PositiveCertification"/> or
		/// <see cref="PgpSignature.CertificationRevocation"/>.
		/// </summary>
		/// <param name="issuer">issuing component key</param>
		/// <param name="target">targeted userid</param>
		/// <param name="contentVerifierBuilderProvider">provider for content verifier builders</param>
		/// <exception cref="PgpSignatureException">if an exception happens during signature verification</exception>
		protected virtual void VerifyUserIdSignature(OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpUserId target, IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider) {
			this.isTested = true;
			try {
				signature.Init(contentVerifierBuilderProvider, issuer.PGPPublicKey);
				isCorrect = signature.VerifyCertification(target.RawUserId, target.PrimaryKey.PGPPublicKey);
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

		/// <summary>
		/// Verify a certification signature over an <see cref="OpenPgpCertificate.OpenPgpUserAttribute"/>.
		/// The signature is of type <see cref="PgpSignature.DefaultCertification"/>, <see cref="PgpSignature.NoCertification"/>,
		/// <see cref="PgpSignature.CasualCertification"/>, <see cref="PgpSignature.PositiveCertification"/> or
		/// <see cref="PgpSignature.CertificationRevocation"/>.
		/// </summary>
		/// <param name="issuer">issuing component key</param>
		/// <param name="target">targeted userid</param>
		/// <param name="contentVerifierBuilderProvider">provider for content verifier builders</param>
		/// <exception cref="PgpSignatureException">if an exception happens during signature verification</exception>
		protected virtual void VerifyUserAttributeSignature(OpenPgpCertificate.OpenPgpComponentKey issuer, OpenPgpCertificate.OpenPgpUserAttribute target, IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider) {
			this.isTested = true;
			try {
				signature.Init(contentVerifierBuilderProvider, issuer.PGPPublicKey);
				isCorrect = signature.VerifyCertification(target.UserAttribute, target.PrimaryKey.PGPPublicKey);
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

		protected override string TargetDisplay {
			get {
				return target.ToString();
			}
		}
	}

	/// <summary>
	/// A component key is either an <see cref="OpenPgpCertificate.OpenPgpPrimaryKey"/>, or an <see cref="OpenPgpCertificate.OpenPgpSubkey"/>.
	/// </summary>
	/// <seealso href="https://openpgp.dev/book/certificates.html#layers-of-keys-in-openpgp"/>
	public abstract partial class OpenPgpComponentKey : OpenPgpCertificate.OpenPgpCertificateComponent {
		protected readonly PgpPublicKey rawPubkey;

		/// <summary>Constructor.</summary>
		/// <param name="rawPubkey">public key</param>
		/// <param name="certificate">certificate</param>
		public OpenPgpComponentKey(PgpPublicKey rawPubkey, OpenPgpCertificate certificate) : base(certificate) {
			this.rawPubkey = rawPubkey;
		}

		/// <summary>
		/// Return the underlying <see cref="PgpPublicKey"/> of this <see cref="OpenPgpCertificate.OpenPgpComponentKey"/>.
		/// </summary>
		/// <value>public key</value>
		public virtual PgpPublicKey PGPPublicKey {
			get {
				return rawPubkey;
			}
		}

		/// <summary>Return the <see cref="KeyIdentifier"/> of this key.</summary>
		/// <value>key identifier</value>
		public virtual KeyIdentifier KeyIdentifier {
			get {
				return rawPubkey.GetKeyIdentifier();
			}
		}

		/// <summary>Return the public key algorithm.</summary>
		/// <value>public key algorithm id</value>
		/// <seealso cref="IPublicKeyAlgorithmTags"/>
		public virtual int Algorithm {
			get {
				return ((int)PGPPublicKey.Algorithm);
			}
		}

		/// <summary>Return the public key version.</summary>
		/// <value>key version</value>
		public virtual int Version {
			get {
				return PGPPublicKey.Version;
			}
		}

		/// <summary>Return the creation time of this key.</summary>
		/// <value>creation time</value>
		public virtual Date CreationTime {
			get {
				return Org.BouncyCastle.Sharpen.NetTypes.ToDate(rawPubkey.CreationTime);
			}
		}

		/// <summary>
		/// Return true, if this <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> represents the primary key of an <see cref="OpenPgpCertificate"/>.
		/// </summary>
		/// <value>true if primary, false if subkey</value>
		public abstract bool IsPrimaryKey { get; }

		public override OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentDKChain = SelfSignatureChains.GetChainAt(evaluationTime);
			if (currentDKChain != null && !currentDKChain.chainLinks.IsEmpty()) {
				return currentDKChain.Signature;
			}
			return null;
		}

		/// <summary>Return true, if the key is currently marked as encryption key.</summary>
		/// <returns>true if the key is an encryption key, false otherwise</returns>
		public virtual bool IsEncryptionKey() {
			return IsEncryptionKey(new Date());
		}

		/// <summary>Return true, if the key is - at evaluation time - marked as an encryption key.</summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>true if key is an encryption key at evaluation time, false otherwise</returns>
		public virtual bool IsEncryptionKey(Date evaluationTime) {
			return IsEncryptionKey(evaluationTime, KeyFlags.EncryptComms, KeyFlags.EncryptStorage);
		}

		/// <summary>
		/// Return true, if the key is - at evaluation time - marked as an encryption key and carries any of the given
		/// key flags.
		///
		/// Note: To check if the key has EITHER flag A or B, call
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <param name="keyFlags">key flags</param>
		/// <returns>true if the key is an encryption key for any of the given key flags</returns>
		/// <remarks>
		/// <code>isEncryptionKey(evalTime, A, B)</code>.
		/// To instead check, if the key has BOTH flags A AND B, call <code>isEncryptionKey(evalTime, A | B)</code>.
		/// </remarks>
		public virtual bool IsEncryptionKey(Date evaluationTime, params int[] keyFlags) {
			if (!rawPubkey.IsEncryptionKey) {
				// Skip keys that are not encryption-capable by algorithm
				return false;
			}
			return HasKeyFlags(evaluationTime, keyFlags);
		}

		/// <summary>Return true, if the key is currently marked as a signing key for message signing.</summary>
		/// <returns>true, if key is currently signing key</returns>
		public virtual bool IsSigningKey() {
			return IsSigningKey(new Date());
		}

		/// <summary>Return true, if the key is - at evaluation time - marked as signing key for message signing.</summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>true if key is signing key at evaluation time</returns>
		public virtual bool IsSigningKey(Date evaluationTime) {
			if (!PublicKeyUtils.IsSigningAlgorithm(((int)rawPubkey.Algorithm))) {
				// Key is not signing-capable by algorithm
				return false;
			}
			return HasKeyFlags(evaluationTime, KeyFlags.SignData);
		}

		/// <summary>
		/// Return true, if the key is currently marked as certification key that can sign 3rd-party certificates.
		/// </summary>
		/// <returns>true, if key is certification key</returns>
		public virtual bool IsCertificationKey() {
			return IsCertificationKey(new Date());
		}

		/// <summary>
		/// Return true, if the key is - at evaluation time - marked as certification key that can sign 3rd-party
		/// certificates.
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>true if key is certification key at evaluation time</returns>
		public virtual bool IsCertificationKey(Date evaluationTime) {
			if (!PublicKeyUtils.IsSigningAlgorithm(((int)rawPubkey.Algorithm))) {
				// Key is not signing-capable by algorithm
				return false;
			}
			return HasKeyFlags(evaluationTime, KeyFlags.CertifyOther);
		}

		protected internal override OpenPgpCertificate.OpenPgpComponentKey KeyComponent {
			get {
				// This already IS a component key
				return this;
			}
		}

		public override int GetHashCode() {
			return PGPPublicKey.GetHashCode();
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
			return PGPPublicKey.Equals(other.PGPPublicKey);
		}
	}

	/// <summary>The primary key of a <see cref="OpenPgpCertificate"/>.</summary>
	public partial class OpenPgpPrimaryKey : OpenPgpCertificate.OpenPgpComponentKey {
		public override string ToString() {
			return "PrimaryKey[" + Long.ToHexString(this.KeyIdentifier.KeyId).ToUpperCase(Locale.GetDefault()) + "]";
		}

		public override string ToDetailString() {
			return "PrimaryKey[" + this.KeyIdentifier + "] (" + UtcUtil.Format(CreationTime) + ")";
		}

		protected internal readonly List<OpenPgpCertificate.OpenPgpIdentityComponent> identityComponents;

		public OpenPgpPrimaryKey(PgpPublicKey rawPubkey, OpenPgpCertificate certificate) : base(rawPubkey, certificate) {
			this.identityComponents = new ArrayList<OpenPgpCertificate.OpenPgpIdentityComponent>();
			Iterator<byte[]> userIds = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.RawUserIds, (Iterator<byte[]>)null);
			while (userIds.HasNext()) {
				identityComponents.Add(new OpenPgpCertificate.OpenPgpUserId(userIds.Next(), this));
			}
			Iterator<PgpUserAttributeSubpacketVector> userAttributes = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.UserAttributes, (Iterator<PgpUserAttributeSubpacketVector>)null);
			while (userAttributes.HasNext()) {
				identityComponents.Add(new OpenPgpCertificate.OpenPgpUserAttribute(userAttributes.Next(), this));
			}
		}

		public override bool IsPrimaryKey {
			get {
				return true;
			}
		}

		/// <summary>Return the latest DirectKey self-signature on this primary key.</summary>
		/// <value>latest direct key self-signature.</value>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature LatestDirectKeySelfSignature {
			get {
				return GetLatestDirectKeySelfSignature(new Date());
			}
		}

		/// <summary>Return the (at evaluation time) latest DirectKey self-signature on this primary key.</summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>latest (at evaluation time) direct key self-signature</returns>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetLatestDirectKeySelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentDKChain = Certificate.GetSelfSignatureChainsFor(this).GetCertificationAt(evaluationTime);
			if (currentDKChain != null && !currentDKChain.chainLinks.IsEmpty()) {
				return currentDKChain.Signature;
			}
			return null;
		}

		/// <summary>Return the latest KeyRevocation self-signature on this primary key.</summary>
		/// <value>latest key revocation self-signature</value>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature LatestKeyRevocationSelfSignature {
			get {
				return GetLatestKeyRevocationSelfSignature(new Date());
			}
		}

		/// <summary>Return the (at evaluation time) latest KeyRevocation self-signature on this primary key.</summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>latest (at evaluation time) key revocation self-signature</returns>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetLatestKeyRevocationSelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentRevocationChain = Certificate.GetSelfSignatureChainsFor(this).GetRevocationAt(evaluationTime);
			if (currentRevocationChain != null && !currentRevocationChain.chainLinks.IsEmpty()) {
				return currentRevocationChain.Signature;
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
			for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = Certificate.Identities.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpComponentSignature identitySig = it.Next().GetLatestSelfSignature(evaluationTime);
				if (identitySig != null) {
					signatures.Add(identitySig);
				}
			}
			OpenPgpCertificate.OpenPgpComponentSignature latest = null;
			for (Iterator<OpenPgpCertificate.OpenPgpComponentSignature> it = signatures.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpComponentSignature signature = it.Next();
				if (latest == null || signature.CreationTime.After(latest.CreationTime)) {
					latest = signature;
				}
			}
			return latest;
		}

		/// <summary>Return all <see cref="OpenPgpCertificate.OpenPgpUserId">OpenPGPUserIds</see> on this key.</summary>
		/// <value>user ids</value>
		public virtual List<OpenPgpCertificate.OpenPgpUserId> UserIDs {
			get {
				List<OpenPgpCertificate.OpenPgpUserId> userIds = new ArrayList<OpenPgpCertificate.OpenPgpUserId>();
				for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = identityComponents.Iterator(); it.HasNext(); ) {
					OpenPgpCertificate.OpenPgpIdentityComponent identity = it.Next();
					if (identity is OpenPgpCertificate.OpenPgpUserId) {
						userIds.Add((OpenPgpCertificate.OpenPgpUserId)identity);
					}
				}
				return userIds;
			}
		}

		/// <summary>
		/// Return a <c>List</c> containing all currently valid <see cref="OpenPgpCertificate.OpenPgpUserId">OpenPGPUserIds</see> on this
		/// primary key.
		/// </summary>
		/// <value>valid userids</value>
		public virtual List<OpenPgpCertificate.OpenPgpUserId> ValidUserIds {
			get {
				return GetValidUserIDs(new Date());
			}
		}

		/// <summary>
		/// Return a <c>List</c> containing all valid (at evaluation time) <see cref="OpenPgpCertificate.OpenPgpUserId">OpenPGPUserIds</see>
		/// on this primary key.
		/// </summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>valid (at evaluation time) userids</returns>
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

		/// <summary>
		/// Return the <see cref="OpenPgpCertificate.OpenPgpUserId"/>, which is - at evaluation time - explicitly marked as primary.
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>explicit primary userid</returns>
		public virtual OpenPgpCertificate.OpenPgpUserId GetExplicitPrimaryUserId(Date evaluationTime) {
			// Return the latest, valid, explicitly marked as primary UserID
			OpenPgpSignature latestBinding = null;
			OpenPgpCertificate.OpenPgpUserId latestUid = null;
			for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = UserIDs.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpUserId userId = it.Next();
				OpenPgpSignature.OpenPgpSignatureSubpacket subpacket = userId.GetApplyingSubpacket(evaluationTime, ISignatureSubpacketTags.PrimaryUserId);
				if (subpacket == null) {
					// Not bound at this time, or not explicit
					continue;
				}
				PrimaryUserId primaryUserId = (PrimaryUserId)subpacket.Subpacket;
				if (!primaryUserId.IsPrimaryUserId) {
					// explicitly marked as not primary
					continue;
				}
				if (latestBinding == null || subpacket.Signature.CreationTime.After(latestBinding.CreationTime)) {
					latestBinding = subpacket.Signature;
					latestUid = userId;
				}
			}
			return latestUid;
		}

		/// <summary>
		/// Return the <see cref="OpenPgpCertificate.OpenPgpUserId"/>, which is - at evaluation time - considered primary,
		/// either because it is explicitly marked as primary userid, or because it is implicitly primary
		/// (e.g. because it is the sole user-id on the key).
		/// </summary>
		/// <param name="evaluationTime">evaluation time</param>
		/// <returns>primary user-id</returns>
		public virtual OpenPgpCertificate.OpenPgpUserId GetExplicitOrImplicitPrimaryUserId(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpUserId explicitPrimaryUserId = GetExplicitPrimaryUserId(evaluationTime);
			if (explicitPrimaryUserId != null) {
				return explicitPrimaryUserId;
			}
			// If no explicitly marked, valid primary UserID is found, return the oldest, valid UserId instead.
			OpenPgpSignature oldestBinding = null;
			OpenPgpCertificate.OpenPgpUserId oldestUid = null;
			for (Iterator<OpenPgpCertificate.OpenPgpUserId> it = UserIDs.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpUserId userId = it.Next();
				OpenPgpCertificate.OpenPgpSignatureChain chain = userId.SignatureChains.GetCertificationAt(evaluationTime);
				if (chain == null) {
					// Not valid at this time
					continue;
				}
				OpenPgpSignature binding = chain.Signature;
				if (oldestBinding == null || binding.CreationTime.Before(oldestBinding.CreationTime)) {
					oldestBinding = binding;
					oldestUid = userId;
				}
			}
			return oldestUid;
		}

		/// <summary>
		/// Return all <see cref="OpenPgpCertificate.OpenPgpUserAttribute">OpenPGPUserAttributes</see> on this key.
		/// </summary>
		/// <value>user attributes</value>
		public virtual List<OpenPgpCertificate.OpenPgpUserAttribute> UserAttributes {
			get {
				List<OpenPgpCertificate.OpenPgpUserAttribute> userAttributes = new ArrayList<OpenPgpCertificate.OpenPgpUserAttribute>();
				for (Iterator<OpenPgpCertificate.OpenPgpIdentityComponent> it = identityComponents.Iterator(); it.HasNext(); ) {
					OpenPgpCertificate.OpenPgpIdentityComponent identity = it.Next();
					if (identity is OpenPgpCertificate.OpenPgpUserAttribute) {
						userAttributes.Add((OpenPgpCertificate.OpenPgpUserAttribute)identity);
					}
				}
				return userAttributes;
			}
		}

		/// <summary>Return all direct-key and key-revocation signatures on the primary key.</summary>
		/// <value>key signatures</value>
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> KeySignatures {
			get {
				Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.Signatures, (Iterator<PgpSignature>)null);
				List<OpenPgpCertificate.OpenPgpComponentSignature> list = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
				while (iterator.HasNext()) {
					PgpSignature sig = iterator.Next();
					int type = sig.SignatureType;
					if (type != PgpSignature.DirectKey && type != PgpSignature.KeyRevocation) {
						continue;
					}
					// try to find issuer for self-signature
					OpenPgpCertificate.OpenPgpComponentKey issuer = Certificate.GetSigningKeyFor(sig);
					list.Add(new OpenPgpCertificate.OpenPgpComponentSignature(sig, issuer, this));
				}
				return list;
			}
		}

		/// <summary>Return all signatures on the given <see cref="OpenPgpCertificate.OpenPgpUserId"/>.</summary>
		/// <param name="identity">user-id</param>
		/// <returns>list of user-id signatures</returns>
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetUserIdSignatures(OpenPgpCertificate.OpenPgpUserId identity) {
			Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetSignaturesForId(identity.RawUserId), (Iterator<PgpSignature>)null);
			return SignIterToList(identity, iterator);
		}

		/// <summary>Return all signatures on the given <see cref="OpenPgpCertificate.OpenPgpUserAttribute"/>.</summary>
		/// <param name="identity">user-attribute</param>
		/// <returns>list of user-attribute signatures</returns>
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetUserAttributeSignatures(OpenPgpCertificate.OpenPgpUserAttribute identity) {
			Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.GetSignaturesForUserAttribute(identity.UserAttribute), (Iterator<PgpSignature>)null);
			return SignIterToList(identity, iterator);
		}

		internal List<OpenPgpCertificate.OpenPgpComponentSignature> SignIterToList(OpenPgpCertificate.OpenPgpIdentityComponent identity, Iterator<PgpSignature> iterator) {
			List<OpenPgpCertificate.OpenPgpComponentSignature> list = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			while (iterator.HasNext()) {
				PgpSignature sig = iterator.Next();
				// try to find issuer for self-signature
				OpenPgpCertificate.OpenPgpComponentKey issuer = Certificate.GetSigningKeyFor(sig);
				list.Add(new OpenPgpCertificate.OpenPgpComponentSignature(sig, issuer, identity));
			}
			return list;
		}
	}

	/// <summary>A subkey on a <see cref="OpenPgpCertificate"/>.</summary>
	public partial class OpenPgpSubkey : OpenPgpCertificate.OpenPgpComponentKey {
		public OpenPgpSubkey(PgpPublicKey rawPubkey, OpenPgpCertificate certificate) : base(rawPubkey, certificate) {
		}

		public override bool IsPrimaryKey {
			get {
				return false;
			}
		}

		public override string ToString() {
			return "Subkey[" + Long.ToHexString(this.KeyIdentifier.KeyId).ToUpperCase(Locale.GetDefault()) + "]";
		}

		public override string ToDetailString() {
			return "Subkey[" + this.KeyIdentifier + "] (" + UtcUtil.Format(CreationTime) + ")";
		}

		/// <summary>Return all subkey-binding and -revocation signatures on the subkey.</summary>
		/// <returns>subkey signatures</returns>
		protected internal virtual List<OpenPgpCertificate.OpenPgpComponentSignature> GetKeySignatures() {
			Iterator<PgpSignature> iterator = Org.BouncyCastle.Sharpen.NetCollections.From(rawPubkey.Signatures, (Iterator<PgpSignature>)null);
			List<OpenPgpCertificate.OpenPgpComponentSignature> list = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
			while (iterator.HasNext()) {
				PgpSignature sig = iterator.Next();
				int type = sig.SignatureType;
				if (type != PgpSignature.SubkeyBinding && type != PgpSignature.SubkeyRevocation) {
					continue;
				}
				// try to find issuer for self-signature
				OpenPgpCertificate.OpenPgpComponentKey issuer = Certificate.GetSigningKeyFor(sig);
				list.Add(new OpenPgpCertificate.OpenPgpComponentSignature(sig, issuer, this));
			}
			return list;
		}
	}

	/// <summary>
	/// An identity bound to the <see cref="OpenPgpCertificate.OpenPgpPrimaryKey"/> of a <see cref="OpenPgpCertificate"/>.
	/// An identity may either be a <see cref="OpenPgpCertificate.OpenPgpUserId"/> or (deprecated) <see cref="OpenPgpCertificate.OpenPgpUserAttribute"/>.
	/// </summary>
	public abstract partial class OpenPgpIdentityComponent : OpenPgpCertificate.OpenPgpCertificateComponent {
		internal readonly OpenPgpCertificate.OpenPgpPrimaryKey primaryKey;

		public OpenPgpIdentityComponent(OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : base(primaryKey.Certificate) {
			this.primaryKey = primaryKey;
		}

		/// <summary>Return the primary key, which this identity belongs to.</summary>
		/// <value>primary key</value>
		public virtual OpenPgpCertificate.OpenPgpPrimaryKey PrimaryKey {
			get {
				return primaryKey;
			}
		}

		public override OpenPgpCertificate.OpenPgpComponentSignature GetLatestSelfSignature(Date evaluationTime) {
			OpenPgpCertificate.OpenPgpSignatureChain currentChain = SelfSignatureChains.GetChainAt(evaluationTime);
			if (currentChain != null && !currentChain.chainLinks.IsEmpty()) {
				return currentChain.Signature;
			}
			return null;
		}

		protected internal override OpenPgpCertificate.OpenPgpComponentKey KeyComponent {
			get {
				return primaryKey;
			}
		}

		/// <summary>
		/// Return all third-party certification signatures issued by the third-party certificate over
		/// this component.
		/// Each certification is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the certification
		/// is the leaf link prepended by the binding signature chain of the issuing third-party
		/// certificate component at certification signature creation time.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <returns>all certifications by the third-party cert as full signature chains</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetCertificationsBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetThirdPartySignatureChainsBy(thirdPartyCertificate).Certifications;
		}

		/// <summary>
		/// Return the latest third-party certification signature issued by the third-party certificate
		/// over this component.
		/// The certification is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the certification
		/// is the leaf link prepended by the binding signature chain of the issuing third-party
		/// certificate component at certification signature creation time.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <returns>latest certification by the third-party cert as full signature chain</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetCertificationBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetCertificationBy(thirdPartyCertificate, new Date());
		}

		/// <summary>
		/// Return the - at evaluation time - latest third-party certification signature issued by the
		/// third-party certificate over this component.
		/// The certification is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the certification
		/// is the leaf link prepended by the binding signature chain of the issuing third-party
		/// certificate component at certification signature creation time.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>at reference time latest certification by the third-party cert as full signature chain</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetCertificationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
			return GetCertificationsBy(thirdPartyCertificate).GetCertificationAt(evaluationTime);
		}

		/// <summary>
		/// Return all third-party revocation signatures issued by the third-party certificate over
		/// this component.
		/// Each revocation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the revocation is the
		/// leaf link prepended by the binding signature chain of the issuing third-party certificate
		/// component at revocation signature creation time.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <returns>all revocations by the third-party cert as full signature chains</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChains GetRevocationsBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetMergedDanglingExternalSignatureChainEndsFrom(thirdPartyCertificate).Revocations;
		}

		/// <summary>
		/// Return the latest third-party revocation signature issued by the third-party certificate
		/// over this component.
		/// The revocation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the revocation is the
		/// leaf link prepended by the binding signature chain of the issuing third-party certificate
		/// component at revocation signature creation time.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <returns>latest revocation by the third-party cert as full signature chain</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate) {
			return GetRevocationBy(thirdPartyCertificate, new Date());
		}

		/// <summary>
		/// Return the - at evaluation time - latest third-party revocation signature issued by the
		/// third-party certificate over this component.
		/// The revocation is returned as an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> where the revocation is the
		/// leaf link prepended by the binding signature chain of the issuing third-party certificate
		/// component at revocation signature creation time.
		/// </summary>
		/// <param name="thirdPartyCertificate">third-party certificate</param>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>at reference time latest revocation by the third-party cert as full signature chain</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationBy(OpenPgpCertificate thirdPartyCertificate, Date evaluationTime) {
			return GetRevocationsBy(thirdPartyCertificate).GetRevocationAt(evaluationTime);
		}

		public override string ToDetailString() {
			return ToString();
		}
	}

	/// <summary>A UserId.</summary>
	public partial class OpenPgpUserId : OpenPgpCertificate.OpenPgpIdentityComponent {
		internal readonly byte[] rawUserId;

		internal readonly string userId;

		public OpenPgpUserId(string userId, OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : this(global::Org.BouncyCastle.Utilities.Strings.ToUtf8ByteArray(userId), primaryKey) {
		}

		/// <summary>
		/// Create a user-id component from the bytes of its user-id packet. RFC 9580 only
		/// recommends UTF-8 for user-ids, so the bytes are kept as they are: certifications over
		/// the user-id are found and verified over these bytes, whatever their encoding.
		/// </summary>
		/// <param name="rawUserId">user-id packet content</param>
		/// <param name="primaryKey">primary key the user-id belongs to</param>
		public OpenPgpUserId(byte[] rawUserId, OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : base(primaryKey) {
			this.rawUserId = Arrays.Clone(rawUserId);
			this.userId = global::Org.BouncyCastle.Utilities.Strings.FromUtf8ByteArray(rawUserId, true);
		}

		/// <summary>
		/// Return the <c>String</c> representation of the <see cref="OpenPgpCertificate.OpenPgpUserId"/>. A user-id that is
		/// not valid UTF-8 is decoded leniently, malformed input replaced, so the returned string is
		/// for display; <see cref="OpenPgpCertificate.OpenPgpUserId.RawUserId"/> returns the bytes certifications are made over.
		/// </summary>
		/// <value>user-id</value>
		public virtual string UserId {
			get {
				return userId;
			}
		}

		/// <summary>Return the user-id as the bytes of its user-id packet.</summary>
		/// <value>user-id bytes</value>
		public virtual byte[] RawUserId {
			get {
				return Arrays.Clone(rawUserId);
			}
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

	/// <summary>
	/// A UserAttribute.
	/// Use of UserAttributes is deprecated in RFC9580.
	/// </summary>
	public partial class OpenPgpUserAttribute : OpenPgpCertificate.OpenPgpIdentityComponent {
		internal readonly PgpUserAttributeSubpacketVector userAttribute;

		public OpenPgpUserAttribute(PgpUserAttributeSubpacketVector userAttribute, OpenPgpCertificate.OpenPgpPrimaryKey primaryKey) : base(primaryKey) {
			this.userAttribute = userAttribute;
		}

		/// <summary>
		/// Return the underlying <see cref="PgpUserAttributeSubpacketVector"/> representing this <see cref="OpenPgpCertificate.OpenPgpUserAttribute"/>.
		/// </summary>
		/// <value>user attribute subpacket vector</value>
		public virtual PgpUserAttributeSubpacketVector UserAttribute {
			get {
				return userAttribute;
			}
		}

		public override string ToString() {
			return "UserAttribute" + userAttribute.ToString();
		}
	}

	/// <summary>
	/// Chain of <see cref="OpenPgpSignature">signatures</see>.
	/// Such a chain originates from a certificates primary key and points towards some certificate component that
	/// is bound to a certificate.
	/// As for example a subkey can only be bound by a primary key that holds either at least one
	/// direct-key self-signature or at least one user-id binding signature, multiple signatures may form
	/// a validity chain.
	/// Another example is a third-party certification over a user-id or certificates primary key. Here, the chain
	/// originates from the certifiers primary key and ends at the user-id or primary key of the signee.
	/// An <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> can either be a certification
	/// (<see cref="OpenPgpCertificate.OpenPgpSignatureChain.IsCertification"/>), e.g. it represents a positive binding,
	/// or it can be a revocation (<see cref="OpenPgpCertificate.OpenPgpSignatureChain.IsRevocation"/>) which invalidates a positive binding.
	/// </summary>
	/// <remarks>
	/// <para>
	/// Example:
	/// <code>
	///                           v-----------\
	///           [PRIMARY KEY 0xAAAA]         \
	///            /         \       \         |
	///           /           \       \__(DIRECT KEY SIG #0)
	///   (USERID BINDING #1) |
	///          |    (SUBKEY BINDING #2)
	///          v           |
	///  [USERID Alice]      v
	///                  [SUBKEY 0xAABB]
	/// </code>
	/// Here, the certificates components are bound like follows:
	/// </para><list type="bullet">
	///     <item><description>Primary Key <c>0xAAAA</c>: <c>[0xAAAA-&gt;#0-&gt;0xAAAA]</c></description></item>
	///     <item><description>UserID <c>Alice</c>: <c>[0xAAAA-&gt;#0-&gt;#1-&gt;Alice]</c></description></item>
	///     <item><description>Subkey <c>0xAABB</c>: <c>[0xAAAA-&gt;#0-&gt;#2-&gt;0xAABB]</c></description></item>
	/// </list>
	/// Note: If the certificate does not carry a direct-key self-signature, the primary user-id
	/// binding would be used as root link in its place.
	/// A binding can also be a revocation. In such case, the whole chain represents a revocation.
	/// <para>
	/// In Web-of-Trust scenarios, signature chains can span multiple certificates.
	/// </para><para>
	/// Example:
	/// <code>
	///                               ________________
	///                              v               |
	///               [PRIMARY KEY 0xAAAA]---(DIRECT KEY SIG #0)
	///               /         |     \
	///  (USERID BINDING #1)    |      \
	///        |                |  (DELEGATION #2)--&gt;[PRIMARY KEY 0xBBBB]
	///        |                \                            |
	///        v                 \                  (USERID BINDING #3)
	/// [USERID Alice]      (CERTIFICATION #4)               |
	///                             \                        v
	///                              \________________&gt;[USERID Bob]
	/// </code>
	/// Here, Alice delegated trust to Bob by issuing a direct key delegation signature (<c>#0</c>)
	/// over Bobs primary key, as well as a 3rd-party certification signature for UserID Bob.
	/// Now there are the following paths of trust from Alice's certificate down to Bobs certificate:
	/// </para><list type="bullet">
	///     <item><description>Bobs Certificate (primary key <c>0xBBBB</c>): <c>[0xAAAA-&gt;#0-&gt;#2-&gt;0xBBBB</c></description></item>
	///     <item><description>Bobs UserID <c>Bob</c>: <c>[0xAAAA-&gt;#0-&gt;#4-&gt;Bob</c></description></item>
	/// </list>
	/// Note, that certificate <c>0xAAAA</c> holds signatures <c>#0,#1</c>, while
	/// certificate <c>0xBBBB</c> holds signatures <c>#2,#3,#4</c>.
	/// </remarks>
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

		/// <summary>
		/// Return the signature from the leaf of the chain, which directly applies to the
		/// <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/>.
		/// </summary>
		/// <value>signature</value>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature Signature {
			get {
				return LeafLink.Signature;
			}
		}

		/// <summary>
		/// Return the first revocation signature in the chain, or null if the chain does not contain any revocations.
		/// </summary>
		/// <returns>first revocation signature</returns>
		public virtual OpenPgpCertificate.OpenPgpComponentSignature GetRevocation() {
			foreach (OpenPgpCertificate.OpenPgpComponentSignature signature in Signatures) {
				if (signature.IsRevocation) {
					return signature;
				}
			}
			return null;
		}

		/// <summary>Return a List of all signatures in the chain.</summary>
		/// <value>list of signatures</value>
		public virtual List<OpenPgpCertificate.OpenPgpComponentSignature> Signatures {
			get {
				List<OpenPgpCertificate.OpenPgpComponentSignature> signatures = new ArrayList<OpenPgpCertificate.OpenPgpComponentSignature>();
				foreach (OpenPgpCertificate.OpenPgpSignatureChain.Link link in chainLinks) {
					signatures.Add(link.Signature);
				}
				return signatures;
			}
		}

		/// <summary>
		/// Return an NEW instance of the <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> with the new link appended.
		/// </summary>
		/// <param name="sig">signature</param>
		/// <returns>new instance</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain Plus(OpenPgpCertificate.OpenPgpComponentSignature sig) {
			if (LeafLinkTargetKey != sig.IssuerComponent) {
				throw new System.ArgumentException("Chain head is not equal to link issuer.");
			}
			OpenPgpCertificate.OpenPgpSignatureChain chain = new OpenPgpCertificate.OpenPgpSignatureChain(this);
			chain.chainLinks.Add(OpenPgpCertificate.OpenPgpSignatureChain.Link.Create(sig));
			return chain;
		}

		/// <summary>
		/// Factory method for creating an <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> with only a single link.
		/// </summary>
		/// <param name="sig">signature</param>
		/// <returns>chain</returns>
		public static OpenPgpCertificate.OpenPgpSignatureChain Direct(OpenPgpCertificate.OpenPgpComponentSignature sig) {
			return new OpenPgpCertificate.OpenPgpSignatureChain(OpenPgpCertificate.OpenPgpSignatureChain.Link.Create(sig));
		}

		/// <summary>
		/// Return the very first link in the chain.
		/// This is typically a link that originates from the issuing certificates primary key.
		/// </summary>
		/// <value>root link</value>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain.Link RootLink {
			get {
				return chainLinks.Get(0);
			}
		}

		/// <summary>Return the issuer of the root link. This is typically the issuing certificates primary key.</summary>
		/// <value>root links issuer</value>
		public virtual OpenPgpCertificate.OpenPgpComponentKey RootLinkIssuer {
			get {
				return RootLink.Signature.Issuer;
			}
		}

		/// <summary>Return the last link in the chain, which applies to the chains target component.</summary>
		/// <value>leaf link</value>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain.Link LeafLink {
			get {
				return chainLinks.Get(chainLinks.Size() - 1);
			}
		}

		/// <summary>
		/// Return the <see cref="OpenPgpCertificate.OpenPgpComponentKey"/> to which the leaf link applies to.
		/// For subkey binding signatures, this is the subkey.
		/// For user-id certification signatures, it is the primary key.
		/// </summary>
		/// <value>target key component of the leaf link</value>
		public virtual OpenPgpCertificate.OpenPgpComponentKey LeafLinkTargetKey {
			get {
				return Signature.TargetKeyComponent;
			}
		}

		/// <summary>
		/// Return true, if the chain only consists of non-revocation signatures and is therefore a certification chain.
		/// </summary>
		/// <value>true if the chain is a certification, false if it contains a revocation link.</value>
		public virtual bool IsCertification {
			get {
				for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
					if (it.Next() is OpenPgpCertificate.OpenPgpSignatureChain.Revocation) {
						return false;
					}
				}
				return true;
			}
		}

		/// <summary>Return true, if the chain contains at least one revocation signature.</summary>
		/// <value>true if the chain is a revocation.</value>
		public virtual bool IsRevocation {
			get {
				for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
					if (it.Next() is OpenPgpCertificate.OpenPgpSignatureChain.Revocation) {
						return true;
					}
				}
				return false;
			}
		}

		/// <summary>Return true, if the chain contains at least one link that represents a hard revocation.</summary>
		/// <value>true if chain is hard revocation, false if it is a certification or soft revocation</value>
		public virtual bool IsHardRevocation {
			get {
				for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> it = chainLinks.Iterator(); it.HasNext(); ) {
					if (it.Next().signature.signature.IsHardRevocation) {
						return true;
					}
				}
				return false;
			}
		}

		/// <summary>
		/// Return the date since which this signature chain is valid.
		/// This is the creation time of the most recent link in the chain.
		/// </summary>
		/// <value>most recent signature creation time</value>
		public virtual Date Since {
			get {
				Date latestDate = null;
				for (global::Org.BouncyCastle.Sharpen.Iterator<object> it = chainLinks.Iterator(); it.HasNext(); ) {
					OpenPgpCertificate.OpenPgpSignatureChain.Link link = (OpenPgpCertificate.OpenPgpSignatureChain.Link)it.Next();
					OpenPgpCertificate.OpenPgpComponentSignature signature = link.Signature;
					Date currentDate = signature.CreationTime;
					if (latestDate == null || currentDate.After(latestDate)) {
						latestDate = currentDate;
					}
				}
				return latestDate;
			}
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
		/// <summary>
		/// Return the date until which the chain link is valid.
		/// This is the earliest expiration time of any signature in the chain.
		/// </summary>
		/// <value>earliest expiration time</value>
		public virtual Date Until {
			get {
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
		}

		/// <summary>
		/// Return true if the chain is effective at the given evaluation date, meaning all link signatures have
		/// been created before the evaluation time, and none signature expires before the evaluation time.
		/// </summary>
		/// <param name="evaluationDate">reference time</param>
		/// <returns>true if chain is effective at evaluation date</returns>
		public virtual bool IsEffectiveAt(Date evaluationDate) {
			if (this.IsHardRevocation) {
				return true;
			}
			Date since = Since;
			Date until = Until;
			// since <= eval <= until
			return !evaluationDate.Before(since) && (until == null || !evaluationDate.After(until));
		}

		/// <summary>Return true if the signature chain is valid, meaning all its chain links are valid.</summary>
		/// <returns>true if chain is valid</returns>
		/// <exception cref="PgpSignatureException">if an exception occurs during signature verification</exception>
		public virtual bool IsValid() {
			OpenPgpCertificate.OpenPgpComponentKey rootKey = RootLinkIssuer;
			if (rootKey == null) {
				throw new MissingIssuerCertException(RootLink.signature, "Missing issuer certificate.");
			}
			OpenPgpCertificate cert = rootKey.Certificate;
			return IsValid(cert.implementation.PgpContentVerifierBuilderProvider(), cert.policy);
		}

		/// <summary>Return true if the signature chain is valid, meaning all its chain links are valid.</summary>
		/// <param name="contentVerifierBuilderProvider">provider for content verifier builders</param>
		/// <param name="policy">algorithm policy</param>
		/// <returns>true if chain is valid</returns>
		/// <exception cref="PgpSignatureException">if an exception occurs during signature verification</exception>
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
			string until = Until == null ? "EndOfTime" : UtcUtil.Format(Until);
			b.Append("From ").Append(UtcUtil.Format(Since)).Append(" until ").Append(until).Append("\n");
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
			if (this.IsHardRevocation) {
				return -1;
			}
			if (other.IsHardRevocation) {
				return 1;
			}
			int compare = -RootLink.Since().CompareTo(other.RootLink.Since());
			if (compare != 0) {
				return compare;
			}
			compare = -LeafLink.Since().CompareTo(other.LeafLink.Since());
			if (compare != 0) {
				return compare;
			}
			if (this.IsRevocation) {
				return 1;
			}
			return -1;
		}

		public virtual global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain.Link> Iterator() {
			return chainLinks.Iterator();
		}

		/// <summary>Link in a <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/>.</summary>
		public abstract partial class Link {
			protected internal readonly OpenPgpCertificate.OpenPgpComponentSignature signature;

			public Link(OpenPgpCertificate.OpenPgpComponentSignature signature) {
				this.signature = signature;
			}

			/// <summary>
			/// Return the <c>Date</c> since when the link is effective.
			/// This is the creation time of the signature.
			/// </summary>
			/// <returns>signature creation time</returns>
			public virtual Date Since() {
				return signature.CreationTime;
			}

			/// <summary>
			/// Return the <c>Date</c> until the signature is effective.
			/// This is, depending on which event is earlier in time, either the signature expiration time,
			/// or the key expiration time.
			/// </summary>
			/// <returns>time until the link is valid</returns>
			public virtual Date Until() {
				Date backSigExpiration = GetBackSigExpirationTime();
				Date expirationTime = signature.ExpirationTime;
				if (expirationTime == null) {
					return backSigExpiration;
				}
				if (backSigExpiration == null || expirationTime.Before(backSigExpiration)) {
					return expirationTime;
				}
				return backSigExpiration;
			}

			/// <summary>Return the expiration time of the primary key binding signature.</summary>
			/// <returns>primary key binding signature expiration time</returns>
			internal Date GetBackSigExpirationTime() {
				if (signature.Signature.SignatureType != PgpSignature.SubkeyBinding) {
					return null;
				}
				PgpSignatureSubpacketVector hashedSubpackets = signature.Signature.HashedSubPackets;
				if (hashedSubpackets == null) {
					return null;
				}
				int keyFlags = signature.Signature.HashedSubPackets.KeyFlags;
				if ((keyFlags & KeyFlags.SignData) != KeyFlags.SignData) {
					return null;
				}
				try {
					PgpSignatureList embeddedSigs = hashedSubpackets.EmbeddedSignatures;
					if (!embeddedSigs.IsEmpty) {
						OpenPgpCertificate.OpenPgpComponentSignature backSig = new OpenPgpCertificate.OpenPgpComponentSignature(embeddedSigs.Get(0), Signature.TargetKeyComponent, Signature.Issuer);
						return backSig.ExpirationTime;
					}
					return null;
				}
				catch (PgpException e) {
					return null;
				}
			}

			/// <summary>Verify the link signature.</summary>
			/// <param name="contentVerifierBuilderProvider">provider for content verifier builders</param>
			/// <param name="policy">algorithm policy</param>
			/// <returns>true if the signature is valid, false otherwise</returns>
			/// <exception cref="PgpSignatureException">if an exception occurs during signature verification</exception>
			public virtual bool Verify(IPgpContentVerifierBuilderProvider contentVerifierBuilderProvider, IOpenPgpPolicy policy) {
				signature.Verify(contentVerifierBuilderProvider, policy);
				// throws if invalid
				return true;
			}

			public override string ToString() {
				return signature.ToString();
			}

			/// <summary>
			/// Factory method for creating Links from component signatures.
			/// Returns either a <see cref="OpenPgpCertificate.OpenPgpSignatureChain.Certification"/> in case the signature is a binding,
			/// or a <see cref="OpenPgpCertificate.OpenPgpSignatureChain.Revocation"/> in case the signature is a revocation signature.
			/// </summary>
			/// <param name="signature">component signature</param>
			/// <returns>link</returns>
			public static OpenPgpCertificate.OpenPgpSignatureChain.Link Create(OpenPgpCertificate.OpenPgpComponentSignature signature) {
				if (signature.IsRevocation) {
					return new OpenPgpCertificate.OpenPgpSignatureChain.Revocation(signature);
				}
				else {
					return new OpenPgpCertificate.OpenPgpSignatureChain.Certification(signature);
				}
			}

			/// <summary>Return the signature of the link.</summary>
			/// <value>signature</value>
			public virtual OpenPgpCertificate.OpenPgpComponentSignature Signature {
				get {
					return signature;
				}
			}
		}

		/// <summary>"Positive" signature chain link.</summary>
		public partial class Certification : OpenPgpCertificate.OpenPgpSignatureChain.Link {
			/// <summary>Positive certification.</summary>
			/// <param name="signature">signature</param>
			public Certification(OpenPgpCertificate.OpenPgpComponentSignature signature) : base(signature) {
			}
		}

		/// <summary>"Negative" signature chain link.</summary>
		public partial class Revocation : OpenPgpCertificate.OpenPgpSignatureChain.Link {
			/// <summary>Revocation.</summary>
			/// <param name="signature">signature</param>
			public Revocation(OpenPgpCertificate.OpenPgpComponentSignature signature) : base(signature) {
			}

			public override Date Since() {
				if (signature.signature.IsHardRevocation) {
					// hard revocations are valid retroactively, so we return the beginning of time here
					return new Date(0L);
				}
				return base.Since();
			}

			public override Date Until() {
				if (signature.signature.IsHardRevocation) {
					// hard revocations do not expire, so they are effective indefinitely
					return new Date(Long.MAX_VALUE);
				}
				return base.Until();
			}
		}
	}

	/// <summary>Collection of multiple <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> objects.</summary>
	public partial class OpenPgpSignatureChains : Iterable<OpenPgpCertificate.OpenPgpSignatureChain> {
		internal readonly OpenPgpCertificate.OpenPgpCertificateComponent targetComponent;

		internal readonly TreeSet<OpenPgpCertificate.OpenPgpSignatureChain> chains = new TreeSet<OpenPgpCertificate.OpenPgpSignatureChain>();

		public OpenPgpSignatureChains(OpenPgpCertificate.OpenPgpCertificateComponent component) {
			this.targetComponent = component;
		}

		/// <summary>Add a single chain to the collection.</summary>
		/// <param name="chain">chain</param>
		public virtual void Add(OpenPgpCertificate.OpenPgpSignatureChain chain) {
			this.chains.Add(chain);
		}

		/// <summary>Add all chains to the collection.</summary>
		/// <param name="otherChains">other chains</param>
		public virtual void AddAll(OpenPgpCertificate.OpenPgpSignatureChains otherChains) {
			this.chains.AddAll(otherChains.chains);
		}

		/// <summary>Return true if the collection is empty.</summary>
		/// <value>true if empty</value>
		public virtual bool IsEmpty {
			get {
				return chains.IsEmpty();
			}
		}

		/// <summary>
		/// Filter for the chains whose signature is made over the key alone: direct-key signatures and
		/// key revocations, leaving out the certifications of user IDs.
		/// </summary>
		/// <returns>direct-key and key revocation signature chains</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChains KeySignatures() {
			OpenPgpCertificate.OpenPgpSignatureChains keySigChains = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				int sigType = chain.Signature.Signature.SignatureType;
				if (sigType == PgpSignature.DirectKey || sigType == PgpSignature.KeyRevocation) {
					keySigChains.Add(chain);
				}
			}
			return keySigChains;
		}

		/// <summary>Filter for certifications.</summary>
		/// <value>certification signature chains</value>
		public virtual OpenPgpCertificate.OpenPgpSignatureChains Certifications {
			get {
				OpenPgpCertificate.OpenPgpSignatureChains certifications = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
				for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
					OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
					if (chain.IsCertification) {
						certifications.Add(chain);
					}
				}
				return certifications;
			}
		}

		/// <summary>Filter for revocations.</summary>
		/// <value>revocation signature chains</value>
		public virtual OpenPgpCertificate.OpenPgpSignatureChains Revocations {
			get {
				OpenPgpCertificate.OpenPgpSignatureChains revocations = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
				for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
					OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
					if (chain.IsRevocation) {
						revocations.Add(chain);
					}
				}
				return revocations;
			}
		}

		/// <summary>
		/// Return the latest positive certification chain for the component which is effective at the given
		/// evaluationTime and cryptographically valid.
		/// </summary>
		/// <param name="evaluationTime">
		/// time for which validity of the <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/> is checked.
		/// </param>
		/// <returns>positive certification chain or null</returns>
		/// <remarks>
		/// RFC 9580, section 5.2.3.10: "An implementation that encounters multiple self-signatures on the same
		/// object MUST select the most recent valid self-signature and ignore all other self-signatures."
		/// A chain which does not verify is therefore skipped rather than returned, so that an appended
		/// signature which does not verify can neither shadow nor displace an older one which does.
		/// </remarks>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetCertificationAt(Date evaluationTime) {
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				bool isEffective = chain.IsEffectiveAt(evaluationTime);
				bool isCertification = chain.IsCertification;
				if (isEffective && isCertification && IsValidChain(chain)) {
					return chain;
				}
			}
			return null;
		}

		/// <summary>Return true if the given chain verifies, false if it does not or cannot be verified.</summary>
		/// <param name="chain">signature chain</param>
		/// <returns>true if the chain is valid</returns>
		internal static bool IsValidChain(OpenPgpCertificate.OpenPgpSignatureChain chain) {
			try {
				return chain.IsValid();
			}
			catch (PgpSignatureException e) {
				// incorrect, rejected by policy or missing its issuer
				return false;
			}
		}

		/// <summary>
		/// Return all <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> objects, which are valid at the given evaluation time.
		/// </summary>
		/// <param name="evaluationTime">reference time</param>
		/// <returns>valid chains at reference time</returns>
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

		/// <summary>
		/// Return the latest negative certification chain for the component which is effective at the given
		/// evaluationTime and cryptographically valid. A revocation which does not verify is skipped.
		/// </summary>
		/// <param name="evaluationTime">
		/// time for which revocation-ness of the <see cref="OpenPgpCertificate.OpenPgpCertificateComponent"/> is checked.
		/// </param>
		/// <returns>negative certification chain or null</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChain GetRevocationAt(Date evaluationTime) {
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (chain.IsRevocation && chain.IsEffectiveAt(evaluationTime) && IsValidChain(chain)) {
					return chain;
				}
			}
			return null;
		}

		/// <summary>
		/// Return an <see cref="OpenPgpCertificate.OpenPgpSignatureChains"/> instance with chains with broken self-signatures removed.
		/// This is done by attempting to verify signature chains where possible.
		/// Signatures by third-party keys cannot be verified, so their chains are left as-is.
		/// However, malformed, broken signatures are filtered out by this method, so broken signatures do not
		/// invalidate certificate components.
		/// </summary>
		/// <param name="verifier">verifier builder provider</param>
		/// <param name="policy">policy</param>
		/// <returns>signature chains with broken self-sigs filtered out</returns>
		internal OpenPgpCertificate.OpenPgpSignatureChains RemoveBrokenSelfSigs(IPgpContentVerifierBuilderProvider verifier, IOpenPgpPolicy policy) {
			OpenPgpCertificate.OpenPgpSignatureChains retain = new OpenPgpCertificate.OpenPgpSignatureChains(targetComponent);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				bool isSelfSig = chain.RootLinkIssuer != null;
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

		/// <summary>
		/// Return all <see cref="OpenPgpCertificate.OpenPgpSignatureChain"/> items which originate from the root <see cref="OpenPgpCertificate.OpenPgpComponentKey"/>.
		/// </summary>
		/// <param name="root">root key</param>
		/// <returns>all chains with root key as origin</returns>
		public virtual OpenPgpCertificate.OpenPgpSignatureChains FromOrigin(OpenPgpCertificate.OpenPgpComponentKey root) {
			OpenPgpCertificate.OpenPgpSignatureChains chainsFromRoot = new OpenPgpCertificate.OpenPgpSignatureChains(root);
			for (global::Org.BouncyCastle.Sharpen.Iterator<OpenPgpCertificate.OpenPgpSignatureChain> it = chains.Iterator(); it.HasNext(); ) {
				OpenPgpCertificate.OpenPgpSignatureChain chain = it.Next();
				if (chain.RootLinkIssuer == root) {
					chainsFromRoot.Add(chain);
				}
			}
			return chainsFromRoot;
		}

		/// <summary>
		/// Return the latest chain, certification or revocation, which is effective at the given evaluation
		/// time and cryptographically valid. A chain which does not verify is skipped, so that an appended
		/// signature which does not verify - a revocation included - cannot displace one which does.
		/// </summary>
		/// <param name="evaluationDate">reference time</param>
		/// <returns>latest valid chain</returns>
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
		for (Iterator<OpenPgpCertificate.OpenPgpComponentKey> it = Keys.Iterator(); it.HasNext(); ) {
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
