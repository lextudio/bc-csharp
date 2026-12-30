namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Base class for OpenPGP public (primary) keys.
 * The public key packet holds the public parameters of an OpenPGP key pair.
 * An OpenPGP certificate (transferable public key) consists of one primary key and optionally multiple subkey packets.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc4880.html#section-5.5.1.1">
 *     RFC4880 - Public-Key Packet</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-packet-type-id-6">
 *     RFC9580 - Public-Key Packet</a>
 * @see <a href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-public-key-packet-tag-6">
 *     LibrePGP - Public-Key Packet</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9980.html">
 *     RFC 9980 - Post-Quantum Cryptography in OpenPGP (key material packets of sec. 4.3.2, 5.3.2 and 6.2.2)</a>
 */
public partial class PublicKeyPacket : ContainedPacket, IPublicKeyAlgorithmTags {
	public const int MAX_LEN = 2 * 1024 * 1024;

	// 2mb; McEliece keys can get ~1mb in size, so allow some margin
	/*
	 * OpenPGP v3 keys are deprecated.
	 * They can only be used with RSA.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-3-public-keys">
	 *     OpenPGP - Version 3 Public Keys</a>
	 */
	public static readonly int Version3 = 3;

	/*
	 * OpenPGP v4 keys are (at the time of writing) widely used, but are subject to some attacks.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-4-public-keys">
	 *     OpenPGP - Version 4 Public Keys</a>
	 */
	public const int Version4 = 4;

	/*
	 * Non-Standard LibrePGP introduced v5, which is only supported by a subset of vendors.
	 */
	public const int LibrePgp5 = 5;

	/*
	 * OpenPGP v6 keys are newly introduced.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-6-public-keys">
	 *     OpenPGP - Version 6 Public Keys</a>
	 */
	public const int Version6 = 6;

	private int version;

	// Creation time of the key stored as seconds since epoch
	private long time;

	private int validDays;

	private int algorithm;

	private IBcpgKey key;

	/*
	 * Parse a {@link PublicKeyPacket} from an OpenPGP {@link BCPGInputStream}.
	 * The packet format is remembered as {@link PacketFormat#LEGACY}.
	 * @param in packet input stream
	 * @throws IOException
	 */
	internal PublicKeyPacket(BcpgInputStream @in) : this(@in, false) {
	}

	/*
	 * Parse a {@link PublicKeyPacket} from an OpenPGP {@link BCPGInputStream}.
	 * If <pre>newPacketFormat</pre> is true, the packet format is remembered as {@link PacketFormat#CURRENT},
	 * otherwise as {@link PacketFormat#LEGACY}.
	 * @param in packet input stream
	 * @param newPacketFormat new packet format
	 * @throws IOException
	 */
	internal PublicKeyPacket(BcpgInputStream @in, bool newPacketFormat) : this(IPacketTags.PUBLIC_KEY, @in, newPacketFormat) {
	}

	/*
	 * Parse a {@link PublicKeyPacket} or {@link PublicSubkeyPacket} from an OpenPGP {@link BCPGInputStream}.
	 * If <pre>keyTag</pre> is {@link #PUBLIC_KEY}, the packet is a primary key.
	 * If instead it is {@link #PUBLIC_SUBKEY}, it is a subkey packet.
	 * If <pre>newPacketFormat</pre> is true, the packet format is remembered as {@link PacketFormat#CURRENT},
	 * otherwise as {@link PacketFormat#LEGACY}.
	 * @param keyTag packet type ID
	 * @param in packet input stream
	 * @param newPacketFormat packet format
	 * @throws IOException if the key packet cannot be parsed
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-3-public-keys">
	 *     OpenPGP - Version 3 Public Keys</a>
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-4-public-keys">
	 *     OpenPGP - Version 4 Public Keys</a>
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-6-public-keys">
	 *     OpenPGP - Version 6 Public Keys</a>
	 * @see <a href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-public-key-packet-formats">
	 *     LibrePGP - Public-Key Packet Formats</a>
	 */
	internal PublicKeyPacket(int keyTag, BcpgInputStream @in, bool newPacketFormat) : base(keyTag, newPacketFormat) {
		version = @in.Read();
		if (version < 2 || version > Version6) {
			throw new UnsupportedPacketVersionException("Unsupported Public Key Packet version encountered: " + version);
		}
		time = StreamUtilities.Read4OctetLength(@in) & 0xFFFFFFFFL;
		if (version == 2 || version == Version3) {
			validDays = StreamUtilities.Read2OctetLength(@in);
		}
		algorithm = (sbyte)((byte)@in.Read());
		long keyOctets = -1;
		if (version == LibrePgp5 || version == Version6) {
			// TODO: Use keyOctets to be able to parse unknown keys
			keyOctets = StreamUtilities.Read4OctetLength(@in);
			if (keyOctets < 0) {
				throw new MalformedPacketException("Octet length cannot be negative.");
			}
		}
		ParseKey(@in, algorithm, keyOctets);
	}

	/*
	 * Construct version 4 public primary key packet.
	 *
	 * @param algorithm public key algorithm id
	 * @param time creation time
	 * @param key key object
	 * @deprecated use versioned {@link #PublicKeyPacket(int, int, Date, BCPGKey)} instead
	 */
	public PublicKeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag algorithm, System.DateTime time, IBcpgKey key) : this(Version4, ((int)algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(time), key) {
		int algorithm_ = ((int)algorithm);
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
	}

	/*
	 * Construct an OpenPGP public primary key packet.
	 * @param version packet version
	 * @param algorithm public key algorithm id
	 * @param time creation time
	 * @param key key object
	 */
	public PublicKeyPacket(int version, int algorithm, Date time, IBcpgKey key) : this(IPacketTags.PUBLIC_KEY, version, algorithm, time, key) {
	}

	/*
	 * Construct an OpenPGP public key packet.
	 * If <pre>keyTag</pre> is {@link #PUBLIC_KEY}, the packet is a primary key.
	 * If instead it is {@link #PUBLIC_SUBKEY}, it is a subkey packet.
	 * @param keyTag public key packet type ID
	 * @param version packet version
	 * @param algorithm public key algorithm id
	 * @param time creation time
	 * @param key key object
	 */
	internal PublicKeyPacket(int keyTag, int version, int algorithm, Date time, IBcpgKey key) : base(keyTag) {
		if (!PublicKeyUtils.IsAlgorithmAllowedForKeyVersion(algorithm, version)) {
			// RFC 9980 sec. 3.5: the PQ(/T) algorithms are for v6 keys only, bar ML-KEM-768+X25519 in v4
			throw new System.ArgumentException("public key algorithm " + algorithm + " MUST NOT be used with a version " + version + " key (RFC 9980 sec. 3.5)");
		}
		this.version = version;
		this.time = time.GetTime() / 1000;
		this.algorithm = algorithm;
		this.key = key;
	}

	/*
	 * Parse algorithm-specific public key material.
	 * @param in input stream which read just up to the public key material
	 * @param algorithmId public key algorithm ID
	 * @param optLen optional: Length of the public key material. -1 if not present.
	 * @throws IOException if the pk material cannot be parsed
	 */
	private void ParseKey(BcpgInputStream @in, int algorithmId, long optLen) {
		try {
			switch (algorithmId) {
			case IPublicKeyAlgorithmTags.RSA_ENCRYPT:
			case IPublicKeyAlgorithmTags.RSA_GENERAL:
			case IPublicKeyAlgorithmTags.RSA_SIGN:
				key = new RsaPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.DSA:
				key = new DsaPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
			case IPublicKeyAlgorithmTags.ELGAMAL_GENERAL:
				key = new ElGamalPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.ECDH:
				key = new ECDHPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.X25519:
				key = new X25519PublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.X448:
				key = new X448PublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.ECDSA:
				key = new ECDsaPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.EDDSA_LEGACY:
				key = new EdDsaPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.Ed25519:
				key = new Ed25519PublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.Ed448:
				key = new Ed448PublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.MLDSA65_Ed25519:
			case IPublicKeyAlgorithmTags.MLDSA87_Ed448:
				key = new MLDsaCompositePublicBcpgKey(algorithmId, @in);
				break;
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128s:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_128f:
			case IPublicKeyAlgorithmTags.SLHDSA_SHAKE_256s:
				key = new SlhDsaPublicBcpgKey(algorithmId, @in);
				break;
			case IPublicKeyAlgorithmTags.MLKEM768_X25519:
			case IPublicKeyAlgorithmTags.MLKEM1024_X448:
				key = new MLKemCompositePublicBcpgKey(algorithmId, @in);
				break;
			default:
				if (version == Version6 || version == LibrePgp5) {
					// with version 5 & 6, we can gracefully handle unknown key types, as the length is known.
					key = new UnknownBcpgKey((int)optLen, @in);
					break;
				}
				throw new System.IO.IOException("unknown PGP public key algorithm encountered: " + algorithm);
			}
		}
		catch (System.Exception e) when (Org.BouncyCastle.Sharpen.Throwables.IsRuntime(e)) {
			throw new MalformedPacketException("Malformed PGP key.", e);
		}
	}

	/*
	 * Return the packet version.
	 * @return packet version
	 */
	public virtual int Version {
		get {
			return version;
		}
	}

	/*
	 * Return the {@link PublicKeyAlgorithmTags algorithm id} of the public key.
	 * @return algorithm id
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(algorithm);
		}
	}

	/*
	 * Only for v3 keys - The time in days since the keys creation, during which the key is valid.
	 *
	 * @return v3 key validity period in days since creation.
	 * @deprecated v4 and v6 keys instead signal their expiration time via the
	 * {@link org.bouncycastle.bcpg.sig.KeyExpirationTime} signature subpacket.
	 */
	public virtual int ValidDays {
		get {
			return validDays;
		}
	}

	/*
	 * Return the keys creation time.
	 * @return creation time of the key
	 */
	public virtual System.DateTime GetTime() {
		return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(time * 1000));
	}

	/*
	 * Return the key object.
	 * @return key
	 */
	public virtual IBcpgKey Key {
		get {
			return key;
		}
	}

	/*
	 * Return the encoded packet contents without the packet frame.
	 * @return encoded packet contents
	 * @throws IOException
	 */
	public virtual byte[] GetEncodedContents() {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut);
		pOut.Write(version);
		StreamUtilities.WriteSeconds(pOut, time);
		if (version <= Version3) {
			StreamUtilities.Write2OctetLength(pOut, validDays);
		}
		pOut.Write(algorithm);
		if (version == Version6 || version == LibrePgp5) {
			StreamUtilities.Write4OctetLength(pOut, key.GetEncoded().Length);
		}
		pOut.WriteObject((BcpgObject)key);
		pOut.Close();
		return bOut.ToByteArray();
	}

	/*
	 * Encode the packet to the OpenPGP {@link BCPGOutputStream}.
	 * If the {@link BCPGOutputStream} packet format is set to {@link PacketFormat#ROUNDTRIP}, the result
	 * of {@link #hasNewPacketFormat()} determines, which packet format is used to encode the packet.
	 * Otherwise, the {@link BCPGOutputStream} dictates which format to use.
	 * @param out packet output stream
	 * @throws IOException
	 */
	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, ((int)PacketTag), GetEncodedContents());
	}

	public static long GetKeyID(PublicKeyPacket publicPk, byte[] fingerprint) {
		int version = publicPk.version;
		if (version <= Version3) {
			RsaPublicBcpgKey rK = (RsaPublicBcpgKey)publicPk.key;
			return rK.Modulus.LongValue();
		}
		return FingerprintUtilities.KeyIDFromFingerprint(version, fingerprint);
	}
}
