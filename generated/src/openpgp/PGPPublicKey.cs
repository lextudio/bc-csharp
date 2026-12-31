namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using CryptlibObjectIdentifiers = Org.BouncyCastle.Asn1.Cryptlib.CryptlibObjectIdentifiers;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DsaPublicBcpgKey = Org.BouncyCastle.Bcpg.DsaPublicBcpgKey;
using ECNamedCurveTable = Org.BouncyCastle.Asn1.X9.ECNamedCurveTable;
using ECPublicBcpgKey = Org.BouncyCastle.Bcpg.ECPublicBcpgKey;
using Ed448PublicBcpgKey = Org.BouncyCastle.Bcpg.Ed448PublicBcpgKey;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using ElGamalPublicBcpgKey = Org.BouncyCastle.Bcpg.ElGamalPublicBcpgKey;
using IGnuObjectIdentifiers = Org.BouncyCastle.Asn1.Gnu.IGnuObjectIdentifiers;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;
using IUserDataPacket = Org.BouncyCastle.Bcpg.IUserDataPacket;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KeyExpirationTime = Org.BouncyCastle.Bcpg.Sig.KeyExpirationTime;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using OctetArrayBcpgKey = Org.BouncyCastle.Bcpg.OctetArrayBcpgKey;
using OpenPgpCertificate = Org.BouncyCastle.Bcpg.OpenPgp.Api.OpenPgpCertificate;
using PublicKeyUtils = Org.BouncyCastle.Bcpg.PublicKeyUtils;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;
using RsaPublicBcpgKey = Org.BouncyCastle.Bcpg.RsaPublicBcpgKey;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using TrustPacket = Org.BouncyCastle.Bcpg.TrustPacket;
using UserAttributePacket = Org.BouncyCastle.Bcpg.UserAttributePacket;
using UserIdPacket = Org.BouncyCastle.Bcpg.UserIdPacket;
using X448PublicBcpgKey = Org.BouncyCastle.Bcpg.X448PublicBcpgKey;
using X9ECParametersHolder = Org.BouncyCastle.Asn1.X9.X9ECParametersHolder;

/// <summary>general class to handle a PGP public key object.</summary>
public partial class PgpPublicKey : IPublicKeyAlgorithmTags {
	private static readonly int[] MASTER_KEY_CERTIFICATION_TYPES = new int[] { PgpSignature.PositiveCertification, PgpSignature.CasualCertification, PgpSignature.NoCertification, PgpSignature.DefaultCertification, PgpSignature.DirectKey };

	internal global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicPk;

	internal TrustPacket trustPk;

	internal List<PgpSignature> keySigs = new ArrayList<PgpSignature>();

	internal List<IUserDataPacket> ids = new ArrayList<IUserDataPacket>();

	internal List<TrustPacket> idTrusts = new ArrayList<TrustPacket>();

	internal List<List<PgpSignature>> idSigs = new ArrayList<List<PgpSignature>>();

	internal List<PgpSignature> subSigs = null;

	private KeyIdentifier keyIdentifier;

	private int keyStrength;

	private void Init(IKeyFingerPrintCalculator fingerPrintCalculator) {
		IBcpgKey key = publicPk.Key;
		byte[] fingerprint = fingerPrintCalculator.CalculateFingerprint(publicPk);
		long keyID = global::Org.BouncyCastle.Bcpg.PublicKeyPacket.GetKeyID(publicPk, fingerprint);
		this.keyIdentifier = new KeyIdentifier(fingerprint, keyID);
		// key strength
		if (publicPk.Version <= global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version3) {
			RsaPublicBcpgKey rK = (RsaPublicBcpgKey)key;
			this.keyStrength = rK.Modulus.BitLength();
		}
		else if (publicPk.Version >= global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version4) {
			if (key is RsaPublicBcpgKey) {
				this.keyStrength = ((RsaPublicBcpgKey)key).Modulus.BitLength();
			}
			else if (key is DsaPublicBcpgKey) {
				this.keyStrength = ((DsaPublicBcpgKey)key).P.BitLength();
			}
			else if (key is ElGamalPublicBcpgKey) {
				this.keyStrength = ((ElGamalPublicBcpgKey)key).P.BitLength();
			}
			else if (key is ECPublicBcpgKey) {
				DerObjectIdentifier curveOID = ((ECPublicBcpgKey)key).CurveOid;
				if (curveOID.Equals(IGnuObjectIdentifiers.Ed25519) || curveOID.Equals(CryptlibObjectIdentifiers.curvey25519)) {
					this.keyStrength = 256;
				}
				else if (curveOID.Equals(IEdECObjectIdentifiers.id_X448)) {
					this.keyStrength = X448PublicBcpgKey.Length * 8;
				}
				else if (curveOID.Equals(IEdECObjectIdentifiers.id_Ed448)) {
					this.keyStrength = Ed448PublicBcpgKey.Length * 8;
				}
				else {
					X9ECParametersHolder ecParameters = ECNamedCurveTable.GetByOidLazy(curveOID);
					if (ecParameters != null) {
						this.keyStrength = ecParameters.Curve.FieldSize;
					}
					else {
						this.keyStrength = -1;
						// unknown
					}
				}
			}
			else if (PublicKeyUtils.IsPQCAlgorithm(((int)publicPk.Algorithm))) {
				// a composite key has no single key length, so report the classical security strength
				// of the parameter set in bits (NIST security category 1, 3 and 5 as 128, 192 and 256)
				this.keyStrength = GetPQCKeyStrength(((int)publicPk.Algorithm));
			}
			else if (key is OctetArrayBcpgKey) {
				this.keyStrength = key.GetEncoded().Length * 8;
			}
		}
	}

	private static int GetPQCKeyStrength(int algorithm) {
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			return 128;
		case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
			return 192;
		case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
		case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			return 256;
		default:
			return -1;
			// unknown
		}
	}

	/// <summary>
	/// Create a PGP public key from a packet descriptor using the passed in fingerPrintCalculator to do calculate
	/// the fingerprint and keyID.
	/// </summary>
	/// <param name="publicKeyPacket">packet describing the public key.</param>
	/// <param name="fingerPrintCalculator">calculator providing the digest support ot create the key fingerprint.</param>
	/// <exception cref="PgpException">if the packet is faulty, or the required calculations fail.</exception>
	public PgpPublicKey(global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicKeyPacket, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.publicPk = publicKeyPacket;
		this.ids = new ArrayList<IUserDataPacket>();
		this.idSigs = new ArrayList<List<PgpSignature>>();
		Init(fingerPrintCalculator);
	}

	/*
	 * Constructor for a sub-key.
	 */
	internal PgpPublicKey(global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicPk, TrustPacket trustPk, List<PgpSignature> sigs, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.publicPk = publicPk;
		this.trustPk = trustPk;
		this.subSigs = sigs;
		Init(fingerPrintCalculator);
	}

	internal PgpPublicKey(PgpPublicKey key, TrustPacket trust, List<PgpSignature> subSigs) {
		this.publicPk = key.publicPk;
		this.trustPk = trust;
		this.subSigs = subSigs;
		this.keyStrength = key.keyStrength;
		this.keyIdentifier = key.keyIdentifier;
	}

	/// <summary>Copy constructor.</summary>
	/// <param name="pubKey">the public key to copy.</param>
	internal PgpPublicKey(PgpPublicKey pubKey) {
		this.publicPk = pubKey.publicPk;
		this.keySigs = new ArrayList<PgpSignature>(pubKey.keySigs);
		this.ids = new ArrayList<IUserDataPacket>(pubKey.ids);
		this.idTrusts = new ArrayList<TrustPacket>(pubKey.idTrusts);
		this.idSigs = new ArrayList<List<PgpSignature>>(pubKey.idSigs.Size());
		for (int i = 0; i != pubKey.idSigs.Size(); i++) {
			this.idSigs.Add(new ArrayList<PgpSignature>((List<PgpSignature>)pubKey.idSigs.Get(i)));
		}
		if (pubKey.subSigs != null) {
			this.subSigs = new ArrayList<PgpSignature>(pubKey.subSigs.Size());
			this.subSigs.AddAll(pubKey.subSigs);
		}
		this.keyStrength = pubKey.keyStrength;
		this.keyIdentifier = pubKey.keyIdentifier;
	}

	internal PgpPublicKey(global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicPk, TrustPacket trustPk, List<PgpSignature> keySigs, List<IUserDataPacket> ids, List<TrustPacket> idTrusts, List<List<PgpSignature>> idSigs, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.publicPk = publicPk;
		this.trustPk = trustPk;
		this.keySigs = keySigs;
		this.ids = ids;
		this.idTrusts = idTrusts;
		this.idSigs = idSigs;
		Init(fingerPrintCalculator);
	}

	internal PgpPublicKey(PgpPublicKey original, TrustPacket trustPk, List<PgpSignature> keySigs, List<IUserDataPacket> ids, List<TrustPacket> idTrusts, List<List<PgpSignature>> idSigs) {
		this.publicPk = original.publicPk;
		this.keyStrength = original.keyStrength;
		this.keyIdentifier = original.keyIdentifier;
		this.trustPk = trustPk;
		this.keySigs = keySigs;
		this.ids = ids;
		this.idTrusts = idTrusts;
		this.idSigs = idSigs;
	}

	/// <summary>
	/// Return a copy of this key carrying only the underlying public-key packet
	/// — user IDs, user-attribute packets, trust packets, key certifications
	/// and subkey-binding signatures are all dropped.
	/// </summary>
	/// <param name="fingerPrintCalculator">
	/// calculator providing the digest support to
	///                              compute the key fingerprint of the copy.
	/// </param>
	/// <returns>
	/// a new <c>PGPPublicKey</c> with the same key material and no
	///         attached user IDs, attributes, trust packets, or signatures.
	/// </returns>
	/// <exception cref="PgpException">if the packet is faulty, or the required calculations fail.</exception>
	/// <remarks>
	/// <para>
	/// Equivalent to <c>new PGPPublicKey(this.getPublicKeyPacket(), fingerPrintCalculator)</c>;
	/// a one-line wrapper that makes the intent explicit and the call site less
	/// boilerplate-heavy. Master/subkey distinction is preserved through the
	/// underlying packet type (<see cref="global::Org.BouncyCastle.Bcpg.PublicKeyPacket"/> vs its
	/// <c>PublicSubkeyPacket</c> subclass).
	/// </para><para>
	/// Typical use cases: producing a minimal key for OpenPGP v6
	/// revocation-certificate distribution, stripping irrelevant user IDs /
	/// attribute packets from a key downloaded from a key server, or wire-size
	/// reduction. Issue #1400.</para>
	/// </remarks>
	public virtual PgpPublicKey CopyMinimal(IKeyFingerPrintCalculator fingerPrintCalculator) {
		return new PgpPublicKey(this.publicPk, fingerPrintCalculator);
	}

	/// <returns>the version of this key.</returns>
	public virtual int Version {
		get {
			return publicPk.Version;
		}
	}

	/// <returns>creation time of key.</returns>
	public virtual System.DateTime CreationTime {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(Org.BouncyCastle.Sharpen.NetTypes.ToDate(publicPk.Time));
		}
	}

	/// <value>
	/// number of valid days from creation time - zero means no
	/// expiry.
	/// </value>
	/// <remarks>
	/// Deprecated. use getValidSeconds(): greater than version 3 keys may be valid for less than a day.
	/// </remarks>
	public virtual int ValidDays {
		get {
			if (publicPk.Version > global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version3) {
				long delta = this.ValidSeconds % (24 * 60 * 60);
				int days = (int)(this.ValidSeconds / (24 * 60 * 60));
				if (delta > 0 && days == 0) {
					return 1;
				}
				else {
					return days;
				}
			}
			else {
				return publicPk.ValidDays;
			}
		}
	}

	/// <summary>Return the trust data associated with the public key, if present.</summary>
	/// <value>a byte array with trust data, null otherwise.</value>
	public virtual byte[] TrustData {
		get {
			if (trustPk == null) {
				return null;
			}
			return Arrays.Clone(trustPk.LevelAndTrustAmount);
		}
	}

	/// <value>
	/// number of valid seconds from creation time - zero means no
	/// expiry.
	/// <para>
	/// Security note: the returned value is taken from key/binding signatures
	/// that are not cryptographically verified by this class, so a tampered
	/// transferable key can misreport expiry. For trust decisions use
	/// <see cref="OpenPgpCertificate.ExpirationTime"/>,
	/// which derives expiry from a verified self-signature.</para>
	/// </value>
	public virtual long ValidSeconds {
		get {
			if (publicPk.Version > global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version3) {
				if (this.IsMasterKey) {
					for (int i = 0; i != MASTER_KEY_CERTIFICATION_TYPES.Length; i++) {
						long seconds = GetExpirationTimeFromSig(true, MASTER_KEY_CERTIFICATION_TYPES[i]);
						if (seconds >= 0) {
							return seconds;
						}
					}
				}
				else {
					long seconds = GetExpirationTimeFromSig(false, PgpSignature.SubkeyBinding);
					if (seconds >= 0) {
						return seconds;
					}
					seconds = GetExpirationTimeFromSig(false, PgpSignature.DirectKey);
					if (seconds >= 0) {
						return seconds;
					}
				}
				return 0;
			}
			else {
				return (long)publicPk.ValidDays * 24 * 60 * 60;
			}
		}
	}

	private long GetExpirationTimeFromSig(bool selfSigned, int signatureType) {
		long keyID = KeyId;
		long expiryTime = -1;
		long lastDate = -1;
		Iterator<PgpSignature> signatures = Org.BouncyCastle.Sharpen.NetCollections.From(this.GetSignaturesOfType(signatureType), (Iterator<PgpSignature>)null);
		while (signatures.HasNext()) {
			PgpSignature sig = (PgpSignature)signatures.Next();
			if (sig.KeyId == keyID) {
				// RFC 4880 5.2.4.1: the most recent self-signature wins, even if
				// it omits the Key Expiration Time subpacket (which removes any
				// previously asserted expiry).
				long thisDate = Org.BouncyCastle.Sharpen.NetTypes.ToDate(sig.CreationTime).GetTime();
				if (thisDate > lastDate) {
					lastDate = thisDate;
					PgpSignatureSubpacketVector hashed = sig.HashedSubPackets;
					expiryTime = hashed == null ? 0L : hashed.KeyExpirationTime;
				}
			}
			else if (!selfSigned) {
				PgpSignatureSubpacketVector hashed = sig.HashedSubPackets;
				if (hashed != null) {
					SignatureSubpacket keyExpireTime = hashed.GetSubpacket((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.KeyExpireTime));
					if (keyExpireTime != null) {
						long current = ((KeyExpirationTime)keyExpireTime).Time;
						if (current == 0 || current > expiryTime) {
							expiryTime = current;
						}
					}
				}
			}
		}
		return expiryTime;
	}

	/// <summary>Return the keyID associated with the public key.</summary>
	/// <returns>long</returns>
	public virtual long KeyId {
		get {
			return keyIdentifier.KeyId;
		}
	}

	/// <summary>Return a <see cref="KeyIdentifier"/> identifying this key.</summary>
	/// <value>key identifier</value>
	public virtual KeyIdentifier KeyIdentifier {
		get {
			return keyIdentifier;
		}
	}

	/// <summary>Return the fingerprint of the public key.</summary>
	/// <value>key fingerprint.</value>
	public virtual byte[] Fingerprint {
		get {
			return keyIdentifier.Fingerprint;
		}
	}

	public virtual bool HasFingerprint(byte[] fingerprint) {
		return keyIdentifier.HasFingerprint(fingerprint);
	}

	/// <summary>Return true if this key has an algorithm type that makes it suitable to use for encryption.</summary>
	/// <returns>true if the key algorithm is suitable for encryption.</returns>
	/// <remarks>
	/// Note: with version 4 keys KeyFlags subpackets should also be considered when present for
	/// determining the preferred use of the key.
	/// </remarks>
	public virtual bool IsEncryptionKey {
		get {
			int algorithm = ((int)publicPk.Algorithm);
			return ((algorithm == IPublicKeyAlgorithmTags.RsaGeneral) || (algorithm == IPublicKeyAlgorithmTags.RsaEncrypt) || (algorithm == IPublicKeyAlgorithmTags.ElgamalEncrypt) || (algorithm == IPublicKeyAlgorithmTags.ElgamalGeneral) || (algorithm == IPublicKeyAlgorithmTags.DiffieHellman) || (algorithm == IPublicKeyAlgorithmTags.Ecdh) || (algorithm == IPublicKeyAlgorithmTags.X448) || (algorithm == IPublicKeyAlgorithmTags.X25519) || (algorithm == IPublicKeyAlgorithmTags.Mlkem768X25519) || (algorithm == IPublicKeyAlgorithmTags.Mlkem1024X448));
		}
	}

	/// <summary>Return true if this could be a master key.</summary>
	/// <returns>true if a master key.</returns>
	public virtual bool IsMasterKey {
		get {
			// this might seem a bit excessive, but we're also trying to flag something can't be a master key.
			return !(publicPk is PublicSubkeyPacket) && !(this.IsEncryptionKey && ((int)publicPk.Algorithm) != IPublicKeyAlgorithmTags.RsaGeneral);
		}
	}

	/// <summary>Return the algorithm code associated with the public key.</summary>
	/// <returns>int</returns>
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(((int)publicPk.Algorithm));
		}
	}

	/// <summary>
	/// Return the strength of the key in bits: the modulus size for RSA, DSA and ElGamal, the field size for
	/// an EC curve, the key length for X25519/X448 and Ed25519/Ed448. The RFC 9980 PQ(/T) algorithms have no
	/// single key length, so for them the classical security strength of the parameter set is reported
	/// instead - 128, 192 or 256 for NIST security category 1, 3 or 5.
	/// </summary>
	/// <returns>bit strength of key.</returns>
	public virtual int BitStrength {
		get {
			return keyStrength;
		}
	}

	/// <summary>Return any userIDs associated with the key.</summary>
	/// <value>an iterator of Strings.</value>
	public virtual System.Collections.Generic.IEnumerable<System.String> UserIds {
		get {
			List<string> temp = new ArrayList<string>();
			for (int i = 0; i != ids.Size(); i++) {
				if (ids.Get(i) is UserIdPacket) {
					try {
						temp.Add(((UserIdPacket)ids.Get(i)).Id);
					}
					catch (System.ArgumentException e) {
						// Skip non-UTF8 user-ids
					}
				}
			}
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.String, string>(temp.Iterator());
		}
	}

	/// <summary>
	/// Return any userIDs associated with the key in raw byte form. No attempt is made
	/// to convert the IDs into Strings.
	/// </summary>
	/// <value>an iterator of byte[].</value>
	public virtual System.Collections.Generic.IEnumerable<System.Byte[]> RawUserIds {
		get {
			List<byte[]> temp = new ArrayList<byte[]>();
			for (int i = 0; i != ids.Size(); i++) {
				if (ids.Get(i) is UserIdPacket) {
					temp.Add(((UserIdPacket)ids.Get(i)).RawId);
				}
			}
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<System.Byte[], byte[]>(temp.Iterator());
		}
	}

	/// <summary>Return any user attribute vectors associated with the key.</summary>
	/// <value>an iterator of PGPUserAttributeSubpacketVector objects.</value>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpUserAttributeSubpacketVector> UserAttributes {
		get {
			List<PgpUserAttributeSubpacketVector> temp = new ArrayList<PgpUserAttributeSubpacketVector>();
			for (int i = 0; i != ids.Size(); i++) {
				if (ids.Get(i) is PgpUserAttributeSubpacketVector) {
					temp.Add((PgpUserAttributeSubpacketVector)ids.Get(i));
				}
			}
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpUserAttributeSubpacketVector, PgpUserAttributeSubpacketVector>(temp.Iterator());
		}
	}

	/// <summary>Return any signatures associated with the passed in id.</summary>
	/// <param name="id">the id to be matched.</param>
	/// <returns>an iterator of PGPSignature objects.</returns>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> GetSignaturesForId(string id) {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(GetSignaturesForId(new UserIdPacket(id)));
	}

	/// <summary>Return any signatures associated with the passed in id.</summary>
	/// <param name="rawID">the id to be matched in raw byte form.</param>
	/// <returns>an iterator of PGPSignature objects.</returns>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> GetSignaturesForId(byte[] rawID) {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(GetSignaturesForId(new UserIdPacket(rawID)));
	}

	/// <summary>Return any signatures associated with the passed in key identifier keyID.</summary>
	/// <param name="keyID">the key id to be matched.</param>
	/// <returns>an iterator of PGPSignature objects issued by the key with keyID.</returns>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> GetSignaturesForKeyID(long keyID) {
		List<PgpSignature> sigs = new ArrayList<PgpSignature>();
		for (Iterator<PgpSignature> it = Org.BouncyCastle.Sharpen.NetCollections.From(Signatures, (Iterator<PgpSignature>)null); it.HasNext(); ) {
			PgpSignature sig = (PgpSignature)it.Next();
			if (sig.KeyId == keyID) {
				sigs.Add(sig);
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(sigs.Iterator());
	}

	public virtual Iterator<PgpSignature> GetSignaturesForKey(KeyIdentifier identifier) {
		List<PgpSignature> sigs = new ArrayList<PgpSignature>();
		for (Iterator<PgpSignature> it = Org.BouncyCastle.Sharpen.NetCollections.From(Signatures, (Iterator<PgpSignature>)null); it.HasNext(); ) {
			PgpSignature sig = (PgpSignature)it.Next();
			if (identifier.IsPresentIn(sig.KeyIdentifiers)) {
				sigs.Add(sig);
			}
		}
		return sigs.Iterator();
	}

	private Iterator<PgpSignature> GetSignaturesForId(UserIdPacket id) {
		List<PgpSignature> signatures = new ArrayList<PgpSignature>();
		bool userIdFound = false;
		for (int i = 0; i != ids.Size(); i++) {
			if (id.Equals(ids.Get(i))) {
				userIdFound = true;
				signatures.AddAll((List<PgpSignature>)idSigs.Get(i));
			}
		}
		return userIdFound ? signatures.Iterator() : null;
	}

	/// <summary>Return an iterator of signatures associated with the passed in user attributes.</summary>
	/// <param name="userAttributes">the vector of user attributes to be matched.</param>
	/// <returns>an iterator of PGPSignature objects.</returns>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> GetSignaturesForUserAttribute(PgpUserAttributeSubpacketVector userAttributes) {
		List<PgpSignature> signatures = new ArrayList<PgpSignature>();
		bool attributeFound = false;
		for (int i = 0; i != ids.Size(); i++) {
			if (userAttributes.Equals(ids.Get(i))) {
				attributeFound = true;
				signatures.AddAll((List<PgpSignature>)idSigs.Get(i));
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(attributeFound ? signatures.Iterator() : null);
	}

	/// <summary>Return signatures of the passed in type that are on this key.</summary>
	/// <param name="signatureType">the type of the signature to be returned.</param>
	/// <returns>an iterator (possibly empty) of signatures of the given type.</returns>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> GetSignaturesOfType(int signatureType) {
		List<PgpSignature> l = new ArrayList<PgpSignature>();
		Iterator<PgpSignature> it = Org.BouncyCastle.Sharpen.NetCollections.From(this.Signatures, (Iterator<PgpSignature>)null);
		while (it.HasNext()) {
			PgpSignature sig = (PgpSignature)it.Next();
			if (sig.SignatureType == signatureType) {
				l.Add(sig);
			}
		}
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(l.Iterator());
	}

	/// <summary>Return all signatures/certifications associated with this key.</summary>
	/// <value>an iterator (possibly empty) with all signatures/certifications.</value>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> Signatures {
		get {
			if (subSigs == null) {
				List<PgpSignature> sigs = new ArrayList<PgpSignature>(keySigs);
				for (int i = 0; i != idSigs.Size(); i++) {
					sigs.AddAll((List<PgpSignature>)idSigs.Get(i));
				}
				return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(sigs.Iterator());
			}
			else {
				return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(subSigs.Iterator());
			}
		}
	}

	/// <summary>
	/// Return all signatures/certifications directly associated with this key (ie, not to a user id).
	/// </summary>
	/// <value>an iterator (possibly empty) with all signatures/certifications.</value>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature> KeySignatures {
		get {
			if (subSigs == null) {
				List<PgpSignature> sigs = new ArrayList<PgpSignature>(keySigs);
				return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(sigs.Iterator());
			}
			else {
				return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature, PgpSignature>(subSigs.Iterator());
			}
		}
	}

	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyPacket PublicKeyPacket {
		get {
			return publicPk;
		}
	}

	public virtual byte[] Encoded {
		get {
			ByteArrayOutputStream bOut = new ByteArrayOutputStream();
			this.Encode(bOut, false);
			return bOut.ToByteArray();
		}
	}

	/// <summary>Return an encoding of the key, with trust packets stripped out if forTransfer is true.</summary>
	/// <param name="forTransfer">if the purpose of encoding is to send key to other users.</param>
	/// <returns>a encoded byte array representing the key.</returns>
	/// <remarks>Throws <c>IOException</c> in case of encoding error.</remarks>
	public virtual byte[] GetEncoded(bool forTransfer) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		this.Encode(bOut, forTransfer);
		return bOut.ToByteArray();
	}

	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		Encode(outStream_, false);
	}

	/// <summary>Encode the key to outStream, with trust packets stripped out if forTransfer is true.</summary>
	/// <param name="outStream">stream to write the key encoding to.</param>
	/// <param name="forTransfer">if the purpose of encoding is to send key to other users.</param>
	/// <remarks>Throws <c>IOException</c> in case of encoding error.</remarks>
	public virtual void Encode(System.IO.Stream outStream, bool forTransfer) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		BcpgOutputStream @out = BcpgOutputStream.Wrap(outStream_);
		@out.WritePacket(publicPk);
		if (!forTransfer && trustPk != null) {
			@out.WritePacket(trustPk);
		}
		if (subSigs == null) {
			Utilities.EncodePgpSignatures(@out, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature>(keySigs), false);
			for (int i = 0; i != ids.Size(); i++) {
				if (ids.Get(i) is UserIdPacket) {
					UserIdPacket id = (UserIdPacket)ids.Get(i);
					@out.WritePacket(id);
				}
				else {
					PgpUserAttributeSubpacketVector v = (PgpUserAttributeSubpacketVector)ids.Get(i);
					@out.WritePacket(new UserAttributePacket(v.ToSubpacketArray()));
				}
				if (!forTransfer && idTrusts.Get(i) != null) {
					@out.WritePacket((TrustPacket)idTrusts.Get(i));
				}
				List<PgpSignature> sigs = (List<PgpSignature>)idSigs.Get(i);
				Utilities.EncodePgpSignatures(@out, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature>(sigs), forTransfer);
			}
		}
		else {
			Utilities.EncodePgpSignatures(@out, Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature>(subSigs), forTransfer);
		}
	}

	/// <summary>Check whether this (sub)key has a revocation signature on it.</summary>
	/// <value>boolean indicating whether this (sub)key has been revoked.</value>
	/// <remarks>Deprecated. this method is poorly named, use hasRevocation().</remarks>
	public virtual bool IsRevoked {
		get {
			return HasRevocation();
		}
	}

	/// <summary>Check whether this (sub)key has a revocation signature on it.</summary>
	/// <returns>boolean indicating whether this (sub)key has had a (possibly invalid) revocation attached.</returns>
	public virtual bool HasRevocation() {
		int ns = 0;
		bool revoked = false;
		// subSigs is null for a primary key and non-null for a subkey; it is the reliable discriminator here
		// (isMasterKey can be false for an encryption-algorithm primary, whose subSigs would be null, which
		// previously threw a NullPointerException).
		if (subSigs == null) {
			while (!revoked && (ns < keySigs.Size())) {
				if (((PgpSignature)keySigs.Get(ns++)).SignatureType == PgpSignature.KeyRevocation) {
					revoked = true;
				}
			}
		}
		else {
			while (!revoked && (ns < subSigs.Size())) {
				if (((PgpSignature)subSigs.Get(ns++)).SignatureType == PgpSignature.SubkeyRevocation) {
					revoked = true;
				}
			}
		}
		return revoked;
	}

	/// <summary>Add a certification for an id to the given public key.</summary>
	/// <param name="key">the key the certification is to be added to.</param>
	/// <param name="rawID">the raw bytes making up the user id..</param>
	/// <param name="certification">the new certification.</param>
	/// <returns>the re-certified key.</returns>
	public static PgpPublicKey AddCertification(PgpPublicKey key, byte[] rawID, PgpSignature certification) {
		return AddCert(key, new UserIdPacket(rawID), certification);
	}

	/// <summary>Add a certification for an id to the given public key.</summary>
	/// <param name="key">the key the certification is to be added to.</param>
	/// <param name="id">the id the certification is associated with.</param>
	/// <param name="certification">the new certification.</param>
	/// <returns>the re-certified key.</returns>
	public static PgpPublicKey AddCertification(PgpPublicKey key, string id, PgpSignature certification) {
		return AddCert(key, new UserIdPacket(id), certification);
	}

	/// <summary>Add a certification for the given UserAttributeSubpackets to the given public key.</summary>
	/// <param name="key">the key the certification is to be added to.</param>
	/// <param name="userAttributes">the attributes the certification is associated with.</param>
	/// <param name="certification">the new certification.</param>
	/// <returns>the re-certified key.</returns>
	public static PgpPublicKey AddCertification(PgpPublicKey key, PgpUserAttributeSubpacketVector userAttributes, PgpSignature certification) {
		return AddCert(key, userAttributes, certification);
	}

	private static PgpPublicKey AddCert(PgpPublicKey key, IUserDataPacket id, PgpSignature certification) {
		PgpPublicKey returnKey = new PgpPublicKey(key);
		List<PgpSignature> sigList = null;
		for (int i = 0; i != returnKey.ids.Size(); i++) {
			if (id.Equals(returnKey.ids.Get(i))) {
				sigList = (List<PgpSignature>)returnKey.idSigs.Get(i);
			}
		}
		if (sigList != null) {
			sigList.Add(certification);
		}
		else {
			sigList = new ArrayList<PgpSignature>();
			sigList.Add(certification);
			returnKey.ids.Add(id);
			returnKey.idTrusts.Add(null);
			returnKey.idSigs.Add(sigList);
		}
		return returnKey;
	}

	/// <summary>
	/// Remove any certifications associated with a given user attribute subpacket
	/// on a key.
	/// </summary>
	/// <param name="key">the key the certifications are to be removed from.</param>
	/// <param name="userAttributes">the attributes to be removed.</param>
	/// <returns>the re-certified key, null if the user attribute subpacket was not found on the key.</returns>
	public static PgpPublicKey RemoveCertification(PgpPublicKey key, PgpUserAttributeSubpacketVector userAttributes) {
		return RemoveCert(key, userAttributes);
	}

	/// <summary>Remove any certifications associated with a given id on a key.</summary>
	/// <param name="key">the key the certifications are to be removed from.</param>
	/// <param name="id">the id that is to be removed.</param>
	/// <returns>the re-certified key, null if the id was not found on the key.</returns>
	public static PgpPublicKey RemoveCertification(PgpPublicKey key, string id) {
		return RemoveCert(key, new UserIdPacket(id));
	}

	/// <summary>Remove any certifications associated with a given id on a key.</summary>
	/// <param name="key">the key the certifications are to be removed from.</param>
	/// <param name="rawID">the id that is to be removed in raw byte form.</param>
	/// <returns>the re-certified key, null if the id was not found on the key.</returns>
	public static PgpPublicKey RemoveCertification(PgpPublicKey key, byte[] rawID) {
		return RemoveCert(key, new UserIdPacket(rawID));
	}

	private static PgpPublicKey RemoveCert(PgpPublicKey key, IUserDataPacket id) {
		PgpPublicKey returnKey = new PgpPublicKey(key);
		bool found = false;
		for (int i = returnKey.ids.Size() - 1; i >= 0; i--) {
			if (id.Equals(returnKey.ids.Get(i))) {
				found = true;
				returnKey.ids.Remove(i);
				returnKey.idTrusts.Remove(i);
				returnKey.idSigs.Remove(i);
			}
		}
		return found ? returnKey : null;
	}

	/// <summary>Remove a certification associated with a given id on a key.</summary>
	/// <param name="key">the key the certifications are to be removed from.</param>
	/// <param name="id">the id that the certification is to be removed from (in its raw byte form)</param>
	/// <param name="certification">the certification to be removed.</param>
	/// <returns>the re-certified key, null if the certification was not found.</returns>
	public static PgpPublicKey RemoveCertification(PgpPublicKey key, byte[] id, PgpSignature certification) {
		return RemoveCert(key, new UserIdPacket(id), certification);
	}

	/// <summary>Remove a certification associated with a given id on a key.</summary>
	/// <param name="key">the key the certifications are to be removed from.</param>
	/// <param name="id">the id that the certification is to be removed from.</param>
	/// <param name="certification">the certification to be removed.</param>
	/// <returns>the re-certified key, null if the certification was not found.</returns>
	public static PgpPublicKey RemoveCertification(PgpPublicKey key, string id, PgpSignature certification) {
		return RemoveCert(key, new UserIdPacket(id), certification);
	}

	/// <summary>Remove a certification associated with a given user attributes on a key.</summary>
	/// <param name="key">the key the certifications are to be removed from.</param>
	/// <param name="userAttributes">the user attributes that the certification is to be removed from.</param>
	/// <param name="certification">the certification to be removed.</param>
	/// <returns>the re-certified key, null if the certification was not found.</returns>
	public static PgpPublicKey RemoveCertification(PgpPublicKey key, PgpUserAttributeSubpacketVector userAttributes, PgpSignature certification) {
		return RemoveCert(key, userAttributes, certification);
	}

	private static PgpPublicKey RemoveCert(PgpPublicKey key, IUserDataPacket id, PgpSignature certification) {
		PgpPublicKey returnKey = new PgpPublicKey(key);
		bool found = false;
		for (int i = 0; i < returnKey.ids.Size(); i++) {
			if (id.Equals(returnKey.ids.Get(i))) {
				found |= ((List<PgpSignature>)returnKey.idSigs.Get(i)).Remove(certification);
			}
		}
		return found ? returnKey : null;
	}

	/// <summary>Add a revocation or some other key certification to a key.</summary>
	/// <param name="key">the key the revocation is to be added to.</param>
	/// <param name="certification">the key signature to be added.</param>
	/// <returns>the new changed public key object.</returns>
	public static PgpPublicKey AddCertification(PgpPublicKey key, PgpSignature certification) {
		if (key.IsMasterKey) {
			if (certification.SignatureType == PgpSignature.SubkeyRevocation) {
				throw new System.ArgumentException("signature type incorrect for master key revocation.");
			}
		}
		else {
			if (certification.SignatureType == PgpSignature.KeyRevocation) {
				throw new System.ArgumentException("signature type incorrect for sub-key revocation.");
			}
		}
		PgpPublicKey returnKey = new PgpPublicKey(key);
		List<PgpSignature> sigs = returnKey.subSigs != null ? returnKey.subSigs : returnKey.keySigs;
		sigs.Add(certification);
		return returnKey;
	}

	/// <summary>Remove a certification from the key.</summary>
	/// <param name="key">the key the certifications are to be removed from.</param>
	/// <param name="certification">the certification to be removed.</param>
	/// <returns>the modified key, null if the certification was not found.</returns>
	public static PgpPublicKey RemoveCertification(PgpPublicKey key, PgpSignature certification) {
		PgpPublicKey returnKey = new PgpPublicKey(key);
		List<PgpSignature> sigs = returnKey.subSigs != null ? returnKey.subSigs : returnKey.keySigs;
		bool found = sigs.Remove(certification);
		for (Iterator<List<PgpSignature>> it = returnKey.idSigs.Iterator(); it.HasNext(); ) {
			List<PgpSignature> idSigs = (List<PgpSignature>)it.Next();
			found |= idSigs.Remove(certification);
		}
		return found ? returnKey : null;
	}

	/// <summary>
	/// Merge this the given local public key with another, potentially fresher copy.
	/// The resulting <see cref="PgpPublicKey"/> contains the sum of both keys user-ids and signatures.
	/// </summary>
	/// <param name="key">local public key</param>
	/// <param name="copy">copy of the public key (e.g. from a key server)</param>
	/// <param name="joinTrustPackets">if true, trust packets from the copy are copied over into the resulting key</param>
	/// <param name="allowSubkeySigsOnNonSubkey">
	/// if true, subkey signatures on the copy will be present in the merged key, even if key was not a subkey before.
	/// </param>
	/// <returns>joined key</returns>
	/// <exception cref="PgpException"></exception>
	/// <remarks>
	/// If joinTrustPackets is set to true and the copy carries a trust packet,
	/// the joined key will copy the trust-packet from the copy.
	/// Otherwise, it will carry the trust packet of the local key.
	/// </remarks>
	public static PgpPublicKey Join(PgpPublicKey key, PgpPublicKey copy, bool joinTrustPackets, bool allowSubkeySigsOnNonSubkey) {
		if (key.KeyId != copy.KeyId) {
			throw new System.ArgumentException("Key-ID mismatch.");
		}
		TrustPacket trustPk = key.trustPk;
		List<PgpSignature> keySigs = new ArrayList<PgpSignature>(key.keySigs);
		List<IUserDataPacket> ids = new ArrayList<IUserDataPacket>(key.ids);
		List<TrustPacket> idTrusts = new ArrayList<TrustPacket>(key.idTrusts);
		List<List<PgpSignature>> idSigs = new ArrayList<List<PgpSignature>>(key.idSigs.Size());
		for (int i = 0; i != key.idSigs.Size(); i++) {
			// copy each list too, the merge below adds to them and key must be left as it was
			idSigs.Add(new ArrayList<PgpSignature>((List<PgpSignature>)key.idSigs.Get(i)));
		}
		List<PgpSignature> subSigs = key.subSigs == null ? null : new ArrayList<PgpSignature>(key.subSigs);
		if (joinTrustPackets) {
			if (copy.trustPk != null) {
				trustPk = copy.trustPk;
			}
		}
		// key signatures
		JoinPgpSignatureList(copy.keySigs, keySigs, true);
		// user-ids and id sigs - the key's indexed once rather than scanned for each of the copy's, the first
		// occurrence keeping its index; an ordered index, as the copy chooses the IDs and so their hash codes
		Map<IUserDataPacket, int?> idIndices = new TreeMap<IUserDataPacket, int?>(MergeOrder.USER_DATA);
		for (int i = 0; i < ids.Size(); i++) {
			IUserDataPacket existingId = (IUserDataPacket)ids.Get(i);
			if (!idIndices.ContainsKey(existingId)) {
				idIndices.Put(existingId, Integers.ValueOf(i));
			}
		}
		for (int idIdx = 0; idIdx < copy.ids.Size(); idIdx++) {
			IUserDataPacket copyId = (IUserDataPacket)copy.ids.Get(idIdx);
			List<PgpSignature> copyIdSigs = new ArrayList<PgpSignature>((List<PgpSignature>)copy.idSigs.Get(idIdx));
			TrustPacket copyTrust = (TrustPacket)copy.idTrusts.Get(idIdx);
			int? existingIdIndexValue = (int?)idIndices.Get(copyId);
			// new user-id
			if (existingIdIndexValue == null) {
				idIndices.Put(copyId, Integers.ValueOf(ids.Size()));
				ids.Add(copyId);
				idSigs.Add(copyIdSigs);
				idTrusts.Add(joinTrustPackets ? copyTrust : null);
				continue;
			}
			// existing user-id
			int existingIdIndex = existingIdIndexValue.IntValue();
			if (joinTrustPackets && copyTrust != null) {
				TrustPacket existingTrust = (TrustPacket)idTrusts.Get(existingIdIndex);
				if (existingTrust == null || Arrays.AreEqual(copyTrust.LevelAndTrustAmount, existingTrust.LevelAndTrustAmount)) {
					idTrusts.Set(existingIdIndex, copyTrust);
				}
			}
			List<PgpSignature> existingIdSigs = (List<PgpSignature>)idSigs.Get(existingIdIndex);
			JoinPgpSignatureList(copyIdSigs, existingIdSigs, true);
		}
		// subSigs
		if (copy.subSigs != null) {
			if (subSigs == null && allowSubkeySigsOnNonSubkey) {
				subSigs = new ArrayList<PgpSignature>(copy.subSigs);
			}
			else {
				JoinPgpSignatureList(copy.subSigs, subSigs, subSigs != null);
			}
		}
		PgpPublicKey merged = new PgpPublicKey(key, trustPk, keySigs, ids, idTrusts, idSigs);
		merged.subSigs = subSigs;
		return merged;
	}

	private static void JoinPgpSignatureList(List<PgpSignature> source, List<PgpSignature> rlt, bool isNotNull) {
		if (!isNotNull) {
			return;
		}
		// rlt is indexed once rather than scanned for each signature of source, which was quadratic, and the
		// index is ordered rather than hashed, as the copy chooses the signature values - see PGPSignature.Identity
		Map<PgpSignature.Identity, int?> indices = new TreeMap<PgpSignature.Identity, int?>();
		for (int i = 0; i < rlt.Size(); i++) {
			PgpSignature.Identity identity = new PgpSignature.Identity((PgpSignature)rlt.Get(i));
			if (!indices.ContainsKey(identity)) {
				indices.Put(identity, Integers.ValueOf(i));
			}
		}
		for (Iterator<PgpSignature> it = source.Iterator(); it.HasNext(); ) {
			PgpSignature copySubSig = (PgpSignature)it.Next();
			PgpSignature.Identity identity = new PgpSignature.Identity(copySubSig);
			int? existingIndex = (int?)indices.Get(identity);
			if (existingIndex != null) {
				int i = existingIndex.IntValue();
				// join existing sig with copy to apply modifications in unhashed subpackets
				rlt.Set(i, PgpSignature.Join((PgpSignature)rlt.Get(i), copySubSig));
			}
			else {
				indices.Put(identity, Integers.ValueOf(rlt.Size()));
				rlt.Add(copySubSig);
			}
		}
	}
}
