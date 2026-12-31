namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using KeyExpirationTime = Org.BouncyCastle.Bcpg.Sig.KeyExpirationTime;

/// <summary>
/// Base class for OpenPGP public (primary) keys.
/// The public key packet holds the public parameters of an OpenPGP key pair.
/// An OpenPGP certificate (transferable public key) consists of one primary key and optionally multiple subkey packets.
/// </summary>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc4880.html#section-5.5.1.1"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-packet-type-id-6"/>
/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-00.html#name-public-key-packet-tag-6"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9980.html"/>
public partial class PublicKeyPacket : ContainedPacket, IPublicKeyAlgorithmTags {
	public const int MaxLen = 2 * 1024 * 1024;

	// 2mb; McEliece keys can get ~1mb in size, so allow some margin
	/// <summary>
	/// OpenPGP v3 keys are deprecated.
	/// They can only be used with RSA.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-3-public-keys"/>
	public static readonly int Version3 = 3;

	/// <summary>OpenPGP v4 keys are (at the time of writing) widely used, but are subject to some attacks.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-4-public-keys"/>
	public const int Version4 = 4;

	/// <summary>Non-Standard LibrePGP introduced v5, which is only supported by a subset of vendors.</summary>
	public const int LibrePgp5 = 5;

	/// <summary>OpenPGP v6 keys are newly introduced.</summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-6-public-keys"/>
	public const int Version6 = 6;

	private int version;

	// Creation time of the key stored as seconds since epoch
	private long time;

	private int validDays;

	private int algorithm;

	private IBcpgKey key;

	/// <summary>
	/// Parse a <see cref="PublicKeyPacket"/> from an OpenPGP <see cref="BcpgInputStream"/>.
	/// The packet format is remembered as <see cref="PacketFormat.Legacy"/>.
	/// </summary>
	/// <param name="in">packet input stream</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	internal PublicKeyPacket(BcpgInputStream @in) : this(@in, false) {
	}

	/// <summary>
	/// Parse a <see cref="PublicKeyPacket"/> from an OpenPGP <see cref="BcpgInputStream"/>.
	/// If
	/// </summary>
	/// <param name="in">packet input stream</param>
	/// <param name="newPacketFormat">new packet format</param>
	/// <remarks>
	/// <code>newPacketFormat</code> is true, the packet format is remembered as <see cref="PacketFormat.Current"/>,
	/// otherwise as <see cref="PacketFormat.Legacy"/>.<para>Throws <c>IOException</c> </para>
	/// </remarks>
	internal PublicKeyPacket(BcpgInputStream @in, bool newPacketFormat) : this(IPacketTags.PublicKey, @in, newPacketFormat) {
	}

	/// <summary>
	/// Parse a <see cref="PublicKeyPacket"/> or <see cref="PublicSubkeyPacket"/> from an OpenPGP <see cref="BcpgInputStream"/>.
	/// If
	/// </summary>
	/// <param name="keyTag">packet type ID</param>
	/// <param name="in">packet input stream</param>
	/// <param name="newPacketFormat">packet format</param>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-3-public-keys"/>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-4-public-keys"/>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-version-6-public-keys"/>
	/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-public-key-packet-formats"/>
	/// <remarks>
	/// <code>keyTag</code> is <see cref="IPacketTags.PublicKey"/>, the packet is a primary key.
	/// If instead it is <see cref="IPacketTags.PublicSubkey"/>, it is a subkey packet.
	/// If <code>newPacketFormat</code> is true, the packet format is remembered as <see cref="PacketFormat.Current"/>,
	/// otherwise as <see cref="PacketFormat.Legacy"/>.<para>Throws <c>IOException</c> if the key packet cannot be parsed</para>
	/// </remarks>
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

	/// <summary>Construct version 4 public primary key packet.</summary>
	/// <param name="algorithm">public key algorithm id</param>
	/// <param name="time">creation time</param>
	/// <param name="key">key object</param>
	/// <remarks>Deprecated. use versioned <see cref="PublicKeyPacket"/> instead</remarks>
	public PublicKeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag algorithm, System.DateTime time, IBcpgKey key) : this(Version4, ((int)algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(time), key) {
		int algorithm_ = ((int)algorithm);
		Date time_ = Org.BouncyCastle.Sharpen.NetTypes.ToDate(time);
	}

	/// <summary>Construct an OpenPGP public primary key packet.</summary>
	/// <param name="version">packet version</param>
	/// <param name="algorithm">public key algorithm id</param>
	/// <param name="time">creation time</param>
	/// <param name="key">key object</param>
	public PublicKeyPacket(int version, int algorithm, Date time, IBcpgKey key) : this(IPacketTags.PublicKey, version, algorithm, time, key) {
	}

	/// <summary>
	/// Construct an OpenPGP public key packet.
	/// If
	/// </summary>
	/// <param name="keyTag">public key packet type ID</param>
	/// <param name="version">packet version</param>
	/// <param name="algorithm">public key algorithm id</param>
	/// <param name="time">creation time</param>
	/// <param name="key">key object</param>
	/// <remarks>
	/// <code>keyTag</code> is <see cref="IPacketTags.PublicKey"/>, the packet is a primary key.
	/// If instead it is <see cref="IPacketTags.PublicSubkey"/>, it is a subkey packet.
	/// </remarks>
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

	/// <summary>Parse algorithm-specific public key material.</summary>
	/// <param name="in">input stream which read just up to the public key material</param>
	/// <param name="algorithmId">public key algorithm ID</param>
	/// <param name="optLen">optional: Length of the public key material. -1 if not present.</param>
	/// <remarks>Throws <c>IOException</c> if the pk material cannot be parsed</remarks>
	private void ParseKey(BcpgInputStream @in, int algorithmId, long optLen) {
		try {
			switch (algorithmId) {
			case IPublicKeyAlgorithmTags.RsaEncrypt:
			case IPublicKeyAlgorithmTags.RsaGeneral:
			case IPublicKeyAlgorithmTags.RsaSign:
				key = new RsaPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.Dsa:
				key = new DsaPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.ElgamalEncrypt:
			case IPublicKeyAlgorithmTags.ElgamalGeneral:
				key = new ElGamalPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.Ecdh:
				key = new ECDHPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.X25519:
				key = new X25519PublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.X448:
				key = new X448PublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.Ecdsa:
				key = new ECDsaPublicBcpgKey(@in);
				break;
			case IPublicKeyAlgorithmTags.EddsaLegacy:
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
			case IPublicKeyAlgorithmTags.Mlkem768X25519:
			case IPublicKeyAlgorithmTags.Mlkem1024X448:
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

	/// <summary>Return the packet version.</summary>
	/// <returns>packet version</returns>
	public virtual int Version {
		get {
			return version;
		}
	}

	/// <summary>Return the <see cref="IPublicKeyAlgorithmTags">algorithm id</see> of the public key.</summary>
	/// <returns>algorithm id</returns>
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(algorithm);
		}
	}

	/// <summary>Only for v3 keys - The time in days since the keys creation, during which the key is valid.</summary>
	/// <returns>v3 key validity period in days since creation.</returns>
	/// <remarks>
	/// Deprecated. v4 and v6 keys instead signal their expiration time via the
	/// <see cref="KeyExpirationTime"/> signature subpacket.
	/// </remarks>
	public virtual int ValidDays {
		get {
			return validDays;
		}
	}

	/// <summary>Return the keys creation time.</summary>
	/// <value>creation time of the key</value>
	public virtual System.DateTime Time {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToDateTime(new Date(time * 1000));
		}
	}

	/// <summary>Return the key object.</summary>
	/// <returns>key</returns>
	public virtual IBcpgKey Key {
		get {
			return key;
		}
	}

	/// <summary>Return the encoded packet contents without the packet frame.</summary>
	/// <value>encoded packet contents</value>
	/// <remarks>Throws <c>IOException</c></remarks>
	public virtual byte[] EncodedContents {
		get {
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
	}

	/// <summary>
	/// Encode the packet to the OpenPGP <see cref="BcpgOutputStream"/>.
	/// If the <see cref="BcpgOutputStream"/> packet format is set to <see cref="PacketFormat.Roundtrip"/>, the result
	/// of <see cref="Packet.HasNewPacketFormat"/> determines, which packet format is used to encode the packet.
	/// Otherwise, the <see cref="BcpgOutputStream"/> dictates which format to use.
	/// </summary>
	/// <param name="out">packet output stream</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, ((int)PacketTag), EncodedContents);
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
