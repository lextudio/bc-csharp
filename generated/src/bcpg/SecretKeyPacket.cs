namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/*
 * Base class for OpenPGP secret (primary) keys.
 */
public partial class SecretKeyPacket : ContainedPacket, IPublicKeyAlgorithmTags {
	public const int MAX_S2K_ENCODING_LEN = 8192;

	// arbitrary
	/*
	 * S2K-usage octet indicating that the secret key material is unprotected.
	 */
	public const int UsageNone = 0x00;

	/*
	 * S2K-usage octet indicating that the secret key material is protected using malleable CFB.
	 * Malleable-CFB-encrypted keys are vulnerable to corruption attacks
	 * that can cause leakage of secret data when the secret key is used.
	 *
	 * @see <a href="https://eprint.iacr.org/2002/076">
	 * Klíma, V. and T. Rosa,
	 * "Attack on Private Signature Keys of the OpenPGP Format,
	 * PGP(TM) Programs and Other Applications Compatible with OpenPGP"</a>
	 * @see <a href="https://www.kopenpgp.com/">
	 * Bruseghini, L., Paterson, K. G., and D. Huigens,
	 * "Victory by KO: Attacking OpenPGP Using Key Overwriting"</a>
	 * @deprecated Use of MalleableCFB is deprecated.
	 * For v4 keys, use {@link #USAGE_SHA1} instead.
	 * For v6 keys use {@link #USAGE_AEAD} instead.
	 */
	public const int UsageChecksum = 0xff;

	/*
	 * S2K-usage octet indicating that the secret key material is protected using a cipher in CFB mode.
	 * CFB-encrypted keys are vulnerable to corruption attacks that can
	 * cause leakage of secret data when the secret key is use.
	 *
	 * @see <a href="https://eprint.iacr.org/2002/076">
	 * Klíma, V. and T. Rosa,
	 * "Attack on Private Signature Keys of the OpenPGP Format,
	 * PGP(TM) Programs and Other Applications Compatible with OpenPGP"</a>
	 * @see <a href="https://www.kopenpgp.com/">
	 * Bruseghini, L., Paterson, K. G., and D. Huigens,
	 * "Victory by KO: Attacking OpenPGP Using Key Overwriting"</a>
	 */
	public const int UsageSha1 = 0xfe;

	/*
	 * S2K-usage octet indicating that the secret key material is protected using an AEAD scheme.
	 * This usage protects against above-mentioned attacks.
	 * Passphrase-protected secret key material in a v6 Secret Key or
	 * v6 Secret Subkey packet SHOULD be protected with AEAD encryption
	 * unless it will be transferred to an implementation that is known
	 * to not support AEAD.
	 * Users should migrate to AEAD with all due speed.
	 */
	public const int UsageAead = 0xfd;

	/*
	 * Externally-backed secret key material.
	 * S2K-usage octet indicating that the secret key material is stored externally, e.g. on a hardware device.
	 * The draft specification is an alternative to GnuPGs proprietary {@link S2K#GNU_DUMMY_S2K} mechanism.
	 * <p>
	 * NOTE: this code point is <em>provisional</em>. draft-ietf-openpgp-external-secrets-01 sec. 2 records
	 * it as "TBD (252?)" and IANA has not yet assigned it, so the value here tracks the draft's suggestion
	 * and is subject to change if a different octet is allocated. Do not rely on it for long-term storage.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 */
	public const int USAGE_EXTERNAL = 0xfc;

	/*
	 * When the locator hint is set to "best effort", no additional data may be stored in the locator hint field.
	 * A consuming implementation MUST ignore any additional data in the locator hint field, and perform a
	 * "best effort" search.
	 */
	public const int EXTERNAL_KEY_BEST_EFFORT = 0;

	/*
	 * Maximum accepted length of the external key locator hint of a version 4 secret key packet, whose
	 * hint is not length-prefixed and so is bounded only by the packet. Mirrors
	 * {@link SignaturePacket#MAX_SUBPACKET_LEN}.
	 */
	public const int MAX_EXTERNAL_LOCATOR_HINT_LEN = 2 * 1024 * 1024;

	/*
	 * Maximum length of the external key locator hint of a version 5 or 6 secret key packet, whose
	 * conditional parameters are prefixed with a one-octet count (RFC 9580 sec. 5.5.3).
	 */
	public const int MAX_V6_EXTERNAL_LOCATOR_HINT_LEN = 255;

	private global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket;

	private byte[] secKeyData;

	private int s2kUsage;

	private int encAlgorithm;

	private int aeadAlgorithm;

	private global::Org.BouncyCastle.Bcpg.S2k s2k;

	private byte[] iv;

	private byte[] externalKeyLocatorHint;

	/*
	 * Parse a primary OpenPGP secret key packet from the given OpenPGP {@link BCPGInputStream}.
	 * The packet format is remembered as {@link PacketFormat#LEGACY}.
	 * @param in packet input stream
	 * @throws IOException
	 */
	internal SecretKeyPacket(BcpgInputStream @in) : this(@in, false) {
	}

	/*
	 * Parse a primary OpenPGP secret key packet from the given OpenPGP {@link BCPGInputStream}.
	 * If <pre>newPacketFormat</pre> is true, the packet format will be remembered as {@link PacketFormat#CURRENT},
	 * otherwise as {@link PacketFormat#LEGACY}.
	 * @param in packet input stream
	 * @param newPacketFormat current or legacy packet format
	 * @throws IOException
	 */
	internal SecretKeyPacket(BcpgInputStream @in, bool newPacketFormat) : this(IPacketTags.SECRET_KEY, @in, newPacketFormat) {
	}

	/*
	 * Parse a {@link SecretKeyPacket} or {@link SecretSubkeyPacket} from an OpenPGP {@link BCPGInputStream}.
	 * The return type depends on the <pre>keyTag</pre>:
	 * {@link PacketTags#SECRET_KEY} means the result is a {@link SecretKeyPacket}.
	 * {@link PacketTags#SECRET_SUBKEY} results in a {@link SecretSubkeyPacket}.
	 *
	 * @param keyTag packet type ID
	 * @param in packet input stream
	 * @param newPacketFormat packet format
	 * @throws IOException if the secret key packet cannot be parsed
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-secret-key-packet-formats">
	 *     OpenPGP - Secret-Key Packet Formats</a>
	 * @see <a href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-secret-key-packet-formats">
	 *     LibrePGP - Secret-Key Packet Formats</a>
	 * @see <a href="https://datatracker.ietf.org/doc/draft-dkg-openpgp-hardware-secrets/">
	 *     Hardware-Backed Secret Keys</a>
	 */
	internal SecretKeyPacket(int keyTag, BcpgInputStream @in, bool newPacketFormat) : base(keyTag, newPacketFormat) {
		if (this is SecretSubkeyPacket) {
			pubKeyPacket = new PublicSubkeyPacket(@in, newPacketFormat);
		}
		else {
			pubKeyPacket = new global::Org.BouncyCastle.Bcpg.PublicKeyPacket(@in, newPacketFormat);
		}
		int version = pubKeyPacket.Version;
		s2kUsage = @in.Read();
		int conditionalParameterLength = -1;
		if (version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.LibrePgp5 || (version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version6 && s2kUsage != UsageNone)) {
			// TODO: Use length to parse unknown parameters
			conditionalParameterLength = @in.Read();
		}
		if (s2kUsage == USAGE_EXTERNAL) {
			if (conditionalParameterLength >= 0) {
				// v5/v6 carry an explicit count of the conditional parameters, which for an external
				// key is exactly the locator hint - honour it, rather than reading to end of stream.
				externalKeyLocatorHint = new byte[conditionalParameterLength];
				@in.ReadFully(externalKeyLocatorHint);
			}
			else {
				// v4 has no count: the hint is the remainder of the packet (draft sec. 2). Bound the
				// read - a partial-length packet body shares the underlying stream (BCPGInputStream
				// hands back "this"), so an unbounded readAll() would consume the rest of the input
				// and turn a short header into an arbitrary allocation.
				externalKeyLocatorHint = Streams.ReadAllLimited(@in, MAX_EXTERNAL_LOCATOR_HINT_LEN);
			}
			return;
		}
		if (s2kUsage == UsageChecksum || s2kUsage == UsageSha1 || s2kUsage == UsageAead) {
			encAlgorithm = @in.Read();
		}
		else {
			encAlgorithm = s2kUsage;
		}
		if (s2kUsage == UsageAead) {
			aeadAlgorithm = @in.Read();
		}
		if (version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version6 && (s2kUsage == UsageSha1 || s2kUsage == UsageAead)) {
			int s2KLen = Packet.SanitizeLength(@in.Read(), MAX_S2K_ENCODING_LEN, "S2K length octet");
			byte[] s2kBytes = new byte[s2KLen];
			@in.ReadFully(s2kBytes);
			try {
				s2k = new global::Org.BouncyCastle.Bcpg.S2k(new ByteArrayInputStream(s2kBytes));
			}
			catch (UnsupportedPacketVersionException e) {
				throw new MalformedPacketException("Unsupported S2K type", e);
			}
		}
		else {
			if (s2kUsage == UsageChecksum || s2kUsage == UsageSha1 || s2kUsage == UsageAead) {
				try {
					s2k = new global::Org.BouncyCastle.Bcpg.S2k(@in);
				}
				catch (UnsupportedPacketVersionException e) {
					throw new MalformedPacketException("Unsupported S2K type", e);
				}
			}
		}
		if (s2kUsage == UsageAead) {
			try {
				iv = new byte[AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm))];
			}
			catch (System.ArgumentException e) {
				throw new MalformedPacketException("Unknown AEAD algorithm", e);
			}
			@in.ReadFully(iv);
		}
		else {
			bool isGNUDummyNoPrivateKey = s2k != null && s2k.Type == global::Org.BouncyCastle.Bcpg.S2k.GNU_DUMMY_S2K && s2k.ProtectionMode == global::Org.BouncyCastle.Bcpg.S2k.GnuProtectionModeNoPrivateKey;
			if (!(isGNUDummyNoPrivateKey)) {
				if (s2kUsage != UsageNone) {
					if (encAlgorithm < 7) {
						iv = new byte[8];
					}
					else {
						iv = new byte[16];
					}
					@in.ReadFully(iv);
				}
			}
		}
		if (version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.LibrePgp5) {
			long keyOctetCount = ((long)@in.Read() << 24) | ((long)@in.Read() << 16) | ((long)@in.Read() << 8) | @in.Read();
			if (s2kUsage == UsageChecksum || s2kUsage == UsageNone) {
				// encoded keyOctetCount does not contain checksum
				keyOctetCount += 2;
			}
			int sanitizedOctetCount = Packet.SanitizeLength((int)keyOctetCount, global::Org.BouncyCastle.Bcpg.PublicKeyPacket.MAX_LEN, "Key octet count");
			this.secKeyData = new byte[sanitizedOctetCount];
			@in.ReadFully(secKeyData);
		}
		else {
			this.secKeyData = @in.ReadAll();
		}
	}

	/*
	 * Create a SecretKeyPacket representing an external secret key ({@link #USAGE_EXTERNAL}).
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 * @param pubKeyPacket public key packet
	 * @param locatorHint optional external key locator hint
	 */
	public SecretKeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, byte[] locatorHint) : this(IPacketTags.SECRET_KEY, pubKeyPacket, locatorHint) {
	}

	/*
	 * Create a SecretKeyPacket representing an external secret key ({@link #USAGE_EXTERNAL}).
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 * @param keyTag key packet type
	 * @param pubKeyPacket public key packet
	 * @param locatorHint optional external key locator hint
	 */
	protected SecretKeyPacket(int keyTag, global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, byte[] locatorHint) : this(keyTag, pubKeyPacket, 0, 0, USAGE_EXTERNAL, null, null, null) {
		byte[] hint = locatorHint == null ? new byte[0] : Arrays.Clone(locatorHint);
		int version = pubKeyPacket.Version;
		if (version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.LibrePgp5 || version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version6) {
			// a v5/v6 secret key prefixes its conditional parameters - here the locator hint - with a
			// one-octet count, so a longer hint could not be encoded: the count would wrap while the
			// hint was still written in full, producing a packet that does not round-trip
			if (hint.Length > MAX_V6_EXTERNAL_LOCATOR_HINT_LEN) {
				throw new System.ArgumentException("external key locator hint too long for a version " + version + " secret key: " + hint.Length + " > " + MAX_V6_EXTERNAL_LOCATOR_HINT_LEN);
			}
		}
		else if (hint.Length > MAX_EXTERNAL_LOCATOR_HINT_LEN) {
			throw new System.ArgumentException("external key locator hint too long: " + hint.Length + " > " + MAX_EXTERNAL_LOCATOR_HINT_LEN);
		}
		this.externalKeyLocatorHint = hint;
	}

	/*
	 * Construct a {@link SecretKeyPacket}.
	 * Note: <pre>secKeyData</pre> needs to be prepared by applying encryption/checksum beforehand.
	 * @param pubKeyPacket pubkey packet corresponding to this secret key packet.
	 * @param encAlgorithm algorithm id of the symmetric key algorithm that was used to encrypt the secret key material
	 * @param s2k s2k identifier for deriving a key from a passphrase
	 * @param iv IV that was used to encrypt the secret key material
	 * @param secKeyData encrypted/checksum'd secret key material
	 */
	public SecretKeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : this(IPacketTags.SECRET_KEY, pubKeyPacket, ((int)encAlgorithm), s2k, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
	}

	/*
	 * Construct a {@link SecretKeyPacket} or {@link SecretSubkeyPacket}.
	 * Note: <pre>secKeyData</pre> needs to be prepared by applying encryption/checksum beforehand.
	 * @param keyTag packet type ID
	 * @param pubKeyPacket pubkey packet corresponding to this secret key packet.
	 * @param encAlgorithm algorithm id of the symmetric key algorithm that was used to encrypt the secret key material
	 * @param s2k s2k identifier for deriving a key from a passphrase
	 * @param iv IV that was used to encrypt the secret key material
	 * @param secKeyData encrypted/checksum'd secret key material
	 */
	internal SecretKeyPacket(int keyTag, global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, int encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : this(keyTag, pubKeyPacket, encAlgorithm, 0, encAlgorithm != ISymmetricKeyAlgorithmTags.NULL ? UsageChecksum : UsageNone, s2k, iv, secKeyData) {
	}

	/*
	 * Construct a {@link SecretKeyPacket} or {@link SecretSubkeyPacket}.
	 * Note: <pre>secKeyData</pre> needs to be prepared by applying encryption/checksum beforehand.
	 * @param pubKeyPacket pubkey packet corresponding to this secret key packet.
	 * @param encAlgorithm algorithm id of the symmetric key algorithm that was used to encrypt the secret key material
	 * @param s2kUsage octet indicating, how the secert key material was protected
	 * @param s2k s2k identifier for deriving a key from a passphrase
	 * @param iv IV that was used to encrypt the secret key material
	 * @param secKeyData encrypted/checksum'd secret key material
	 */
	public SecretKeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : this(IPacketTags.SECRET_KEY, pubKeyPacket, ((int)encAlgorithm), 0, s2kUsage, s2k, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
	}

	/*
	 * Construct a {@link SecretKeyPacket} or {@link SecretSubkeyPacket}.
	 * Note: <pre>secKeyData</pre> needs to be prepared by applying encryption/checksum beforehand.
	 * @param pubKeyPacket pubkey packet corresponding to this secret key packet.
	 * @param encAlgorithm algorithm id of the symmetric key algorithm that was used to encrypt the secret key material
	 * @param aeadAlgorithm AEAD algorithm scheme used to protect the secret key material
	 * @param s2kUsage octet indicating how the secret key material was encrypted
	 * @param s2k s2k identifier for deriving a key from a passphrase
	 * @param iv IV that was used to encrypt the secret key material
	 * @param secKeyData encrypted/checksum'd secret key material
	 */
	public SecretKeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : this(IPacketTags.SECRET_KEY, pubKeyPacket, ((int)encAlgorithm), ((int)aeadAlgorithm), s2kUsage, s2k, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
	}

	/*
	 * Construct a {@link SecretKeyPacket} or {@link SecretSubkeyPacket}.
	 * Note: <pre>secKeyData</pre> needs to be prepared by applying encryption/checksum beforehand.
	 * @param keyTag packet type ID
	 * @param pubKeyPacket pubkey packet corresponding to this secret key packet.
	 * @param encAlgorithm algorithm id of the symmetric key algorithm that was used to encrypt the secret key material
	 * @param aeadAlgorithm AEAD algorithm scheme used to protect the secret key material with
	 * @param s2kUsage octet indicating how the secret key material was encrypted
	 * @param s2k s2k identifier for deriving a key from a passphrase
	 * @param iv IV that was used to encrypt the secret key material
	 * @param secKeyData encrypted/checksum'd secret key material
	 */
	internal SecretKeyPacket(int keyTag, global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, int encAlgorithm, int aeadAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : base(keyTag, pubKeyPacket.HasNewPacketFormat) {
		this.pubKeyPacket = pubKeyPacket;
		this.encAlgorithm = encAlgorithm;
		this.aeadAlgorithm = aeadAlgorithm;
		this.s2kUsage = s2kUsage;
		this.s2k = s2k;
		this.iv = Arrays.Clone(iv);
		this.secKeyData = secKeyData;
		if (s2k != null && s2k.Type == global::Org.BouncyCastle.Bcpg.S2k.Argon2 && s2kUsage != UsageAead) {
			throw new System.ArgumentException("Argon2 is only used with AEAD (S2K usage octet 253)");
		}
		if (pubKeyPacket.Version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version6) {
			if (s2kUsage == UsageChecksum) {
				throw new System.ArgumentException("Version 6 keys MUST NOT use S2K usage USAGE_CHECKSUM");
			}
		}
	}

	/*
	 * Return the algorithm ID of the symmetric key algorithm that was used to encrypt the secret key material.
	 * @return symmetric key enc algorithm id
	 */
	public virtual global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag EncAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm);
		}
	}

	/*
	 * Return the algorithm ID of the AEAD algorithm that was used to protect the secret key material.
	 * @return aead algorithm id
	 */
	public virtual global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag AeadAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm);
		}
	}

	/*
	 * Return the S2K usage mode indicating how the secret key material is protected.
	 * @return s2k usage
	 */
	public virtual int S2kUsage {
		get {
			return s2kUsage;
		}
	}

	/*
	 * Return the IV that was used to protect the secret key material.
	 * @return IV
	 */
	public virtual byte[] GetIV() {
		return Arrays.Clone(iv);
	}

	/*
	 * Return the S2K identifier describing, how to derive the symmetric key to protect the secret key material with.
	 * @return s2k identifier
	 */
	public virtual global::Org.BouncyCastle.Bcpg.S2k S2k {
		get {
			return s2k;
		}
	}

	/*
	 * Return the public key packet corresponding to the secret key packet.
	 * @return public key packet
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyPacket PublicKeyPacket {
		get {
			return pubKeyPacket;
		}
	}

	/*
	 * Return the encrypted/checksum'd secret key data.
	 * @return secret key data
	 */
	public virtual byte[] GetSecretKeyData() {
		return secKeyData;
	}

	/*
	 * If the key has external private key material (s2k usage {@link #USAGE_EXTERNAL}), return the locator hint data.
	 * If the locator hint is empty, then the secret key is considered "unavailable".
	 * Marking secret key material as "external and unavailable" is appropriate in setups where the secret key
	 * material of a component key is entirely unavailable in a user's current operating environment.
	 * Otherwise, the first octet indicates the type of locator hint according to the OpenPGP External Secret Key
	 * Locator Hints registry.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets#name-openpgp-external-secret-key">
	 *     OpenPGP External Secret Key Locator Hint type registry</a>
	 * @return locator hints data
	 */
	public virtual byte[] GetExternalKeyLocatorHint() {
		if (s2kUsage != USAGE_EXTERNAL) {
			return null;
		}
		return Arrays.Clone(externalKeyLocatorHint);
	}

	/*
	 * Return the encoded packet content without packet frame.
	 * @return encoded packet contents
	 * @throws IOException
	 */
	public virtual byte[] GetEncodedContents() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut);
		pOut.Write(pubKeyPacket.GetEncodedContents());
		pOut.Write(s2kUsage);
		// conditional parameters
		byte[] conditionalParameters = EncodeConditionalParameters();
		if (pubKeyPacket.Version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.LibrePgp5 || (pubKeyPacket.Version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version6 && s2kUsage != UsageNone)) {
			pOut.Write(conditionalParameters.Length);
		}
		pOut.Write(conditionalParameters);
		// encrypted secret key
		if (secKeyData != null && secKeyData.Length > 0) {
			if (pubKeyPacket.Version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.LibrePgp5) {
				int keyOctetCount = secKeyData.Length;
				// v5 keyOctetCount does not include checksum octets
				if (s2kUsage == UsageChecksum || s2kUsage == UsageNone) {
					keyOctetCount -= 2;
				}
				StreamUtilities.Write4OctetLength(pOut, keyOctetCount);
			}
			pOut.Write(secKeyData);
		}
		pOut.Close();
		return bOut.ToByteArray();
	}

	private byte[] EncodeConditionalParameters() {
		if (s2kUsage == USAGE_EXTERNAL) {
			// for an external key the conditional parameters are exactly the locator hint
			return Arrays.Clone(externalKeyLocatorHint);
		}
		ByteArrayOutputStream conditionalParameters = new ByteArrayOutputStream();
		bool hasS2KSpecifier = s2kUsage == UsageChecksum || s2kUsage == UsageSha1 || s2kUsage == UsageAead;
		if (hasS2KSpecifier) {
			conditionalParameters.Write(encAlgorithm);
			if (s2kUsage == UsageAead) {
				conditionalParameters.Write(aeadAlgorithm);
			}
			byte[] encodedS2K = s2k.GetEncoded();
			if (pubKeyPacket.Version == global::Org.BouncyCastle.Bcpg.PublicKeyPacket.Version6) {
				conditionalParameters.Write(encodedS2K.Length);
			}
			conditionalParameters.Write(encodedS2K);
		}
		if (iv != null) {
			// since USAGE_AEAD and other types that use an IV are mutually exclusive,
			// we use the IV field for both v4 IVs and v6 AEAD nonces
			conditionalParameters.Write(iv);
		}
		return conditionalParameters.ToByteArray();
	}

	/*
	 * Encode the packet into the given {@link BCPGOutputStream}.
	 * If the packet output stream has {@link PacketFormat#ROUNDTRIP} set, the packet format to encode the packet length
	 * with depends on the result of {@link #hasNewPacketFormat()}.
	 * Otherwise, the packet output stream dictates the packet format.
	 * @param out packet output stream
	 * @throws IOException
	 */
	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, ((int)PacketTag), GetEncodedContents());
	}
}
