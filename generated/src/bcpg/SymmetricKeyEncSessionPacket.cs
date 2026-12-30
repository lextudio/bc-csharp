namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Basic type for a symmetric encrypted session key packet
 */
public partial class SymmetricKeyEncSessionPacket : ContainedPacket {
	/*
	 * Version 4 SKESK packet.
	 * Used only with {@link SymmetricEncIntegrityPacket#VERSION_1 V1 SEIPD} or {@link SymmetricEncDataPacket SED} packets.
	 */
	public const int Version4 = 4;

	/*
	 * Version 5 SKESK packet.
	 * LibrePGP only.
	 * Used only with {@link AEADEncDataPacket AED} packets.
	 */
	public const int Version5 = 5;

	/*
	 * Version 6 SKESK packet.
	 * Used only with {@link SymmetricEncIntegrityPacket#VERSION_2 V2 SEIPD} packets.
	 */
	public const int Version6 = 6;

	private readonly int version;

	// V4, V5, V6
	private readonly int encAlgorithm;

	// V4, V5, V6
	private readonly int aeadAlgorithm;

	// V5, V6
	private global::Org.BouncyCastle.Bcpg.S2k s2k;

	// V4, V5, V6
	private byte[] secKeyData;

	// V4, V5, V6
	private byte[] iv;

	// V5, V6
	private byte[] authTag;

	// V5, V6
	public SymmetricKeyEncSessionPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public SymmetricKeyEncSessionPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.SYMMETRIC_KEY_ENC_SESSION, newPacketFormat) {
		version = @in.Read();
		if (version == Version4) {
			encAlgorithm = @in.Read();
			aeadAlgorithm = 0;
			s2k = new global::Org.BouncyCastle.Bcpg.S2k(@in);
			this.secKeyData = @in.ReadAll();
		}
		else if (version == Version5 || version == Version6) {
			int ivLen = 0;
			if (version == Version6) {
				// https://www.rfc-editor.org/rfc/rfc9580.html#section-5.3.2-3.2.1
				// SymAlg + AEADAlg + S2KCount + S2K + IV
				ivLen = @in.Read();
				// next5Fields5Count
			}
			encAlgorithm = @in.Read();
			aeadAlgorithm = @in.Read();
			if (version == Version6) {
				// https://www.rfc-editor.org/rfc/rfc9580.html#section-5.3.2-3.5.1
				int s2kOctetCount = @in.Read();
				ivLen = ivLen - 3 - s2kOctetCount;
			}
			else {
				try {
					ivLen = AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
				}
				catch (System.ArgumentException e) {
					throw new MalformedPacketException(e.Message, e);
				}
			}
			if (ivLen < 0) {
				throw new MalformedPacketException("IV length cannot be negative.");
			}
			s2k = new global::Org.BouncyCastle.Bcpg.S2k(@in);
			iv = new byte[ivLen];
			// also called nonce
			if (@in.ReadInto(iv) != iv.Length) {
				throw new System.IO.EndOfStreamException("Premature end of stream.");
			}
			int authTagLen;
			try {
				authTagLen = AeadUtilities.GetAuthTagLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
			}
			catch (System.ArgumentException e) {
				throw new MalformedPacketException("Unknown AEAD algorithm.", e);
			}
			authTag = new byte[authTagLen];
			// Read all trailing bytes
			byte[] sessKeyAndAuthTag = @in.ReadAll();
			if (sessKeyAndAuthTag.Length - authTagLen < 0) {
				throw new MalformedPacketException("AuthTagLen exceeds session key data.");
			}
			// determine session key length by subtracting auth tag
			this.secKeyData = new byte[sessKeyAndAuthTag.Length - authTagLen];
			JavaSystem.Arraycopy(sessKeyAndAuthTag, 0, secKeyData, 0, secKeyData.Length);
			JavaSystem.Arraycopy(sessKeyAndAuthTag, secKeyData.Length, authTag, 0, authTagLen);
		}
		else {
			throw new UnsupportedPacketVersionException("Unsupported PGP symmetric-key encrypted session key packet version encountered: " + version);
		}
	}

	/*
	 * Create a v4 SKESK packet.
	 *
	 * @param encAlgorithm symmetric encryption algorithm
	 * @param s2k          s2k
	 * @param secKeyData   encrypted session key
	 * @deprecated use {@link #createV4Packet(int, S2K, byte[])} instead
	 */
	public SymmetricKeyEncSessionPacket(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData) : base(IPacketTags.SYMMETRIC_KEY_ENC_SESSION) {
		int encAlgorithm_ = ((int)encAlgorithm);
		this.version = Version4;
		this.encAlgorithm = encAlgorithm_;
		this.aeadAlgorithm = 0;
		this.s2k = s2k;
		this.secKeyData = secKeyData;
	}

	/*
	 * Create a v5 or v6 SKESK packet.
	 *
	 * @param encAlgorithm  symmetric encryption algorithm
	 * @param aeadAlgorithm aead algorithm
	 * @param iv            initialization vector
	 * @param s2k           s2k specifier
	 * @param secKeyData    encrypted session key
	 * @param authTag       authentication tag
	 */
	private SymmetricKeyEncSessionPacket(int version, int encAlgorithm, int aeadAlgorithm, byte[] iv, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData, byte[] authTag) : base(IPacketTags.SYMMETRIC_KEY_ENC_SESSION) {
		this.version = version;
		this.encAlgorithm = encAlgorithm;
		this.aeadAlgorithm = aeadAlgorithm;
		this.s2k = s2k;
		this.secKeyData = secKeyData;
		int expectedIVLen = AeadUtilities.GetIVLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
		if (expectedIVLen != iv.Length) {
			throw new System.ArgumentException("Mismatched AEAD IV length. " + "Expected " + expectedIVLen + ", got " + iv.Length);
		}
		this.iv = iv;
		int expectedAuthTagLen = AeadUtilities.GetAuthTagLength((global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm));
		if (expectedAuthTagLen != authTag.Length) {
			throw new System.ArgumentException("Mismatched AEAD AuthTag length. " + "Expected " + expectedAuthTagLen + ", got " + authTag.Length);
		}
		this.authTag = authTag;
	}

	/*
	 * Create a v4 SKESK packet.
	 *
	 * @param encAlgorithm symmetric encryption algorithm
	 * @param s2k          s2k specifier
	 * @param secKeyData   encrypted session key
	 */
	public static SymmetricKeyEncSessionPacket CreateV4Packet(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
		return new SymmetricKeyEncSessionPacket((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm_), s2k, secKeyData);
	}

	/*
	 * Create a v5 SKESK packet.
	 *
	 * @param encAlgorithm  symmetric encryption algorithm
	 * @param aeadAlgorithm aead algorithm
	 * @param iv            initialization vector
	 * @param s2k           s2k specifier
	 * @param secKeyData    encrypted session key
	 * @param authTag       authentication tag
	 */
	public static SymmetricKeyEncSessionPacket CreateV5Packet(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, byte[] iv, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData, byte[] authTag) {
		int encAlgorithm_ = ((int)encAlgorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
		return new SymmetricKeyEncSessionPacket(Version5, encAlgorithm_, aeadAlgorithm_, iv, s2k, secKeyData, authTag);
	}

	/*
	 * Create a v6 SKESK packet.
	 *
	 * @param encAlgorithm  symmetric encryption algorithm
	 * @param aeadAlgorithm aead algorithm
	 * @param s2k           s2k specifier
	 * @param iv            initialization vector
	 * @param secKeyData    encrypted session key
	 * @param authTag       authentication tag
	 */
	public static SymmetricKeyEncSessionPacket CreateV6Packet(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, byte[] iv, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData, byte[] authTag) {
		int encAlgorithm_ = ((int)encAlgorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
		return new SymmetricKeyEncSessionPacket(Version6, encAlgorithm_, aeadAlgorithm_, iv, s2k, secKeyData, authTag);
	}

	/*
	 * @return int
	 */
	public virtual global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag EncAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm);
		}
	}

	/*
	 * @return S2K
	 */
	public virtual global::Org.BouncyCastle.Bcpg.S2k S2k {
		get {
			return s2k;
		}
	}

	/*
	 * @return byte[]
	 */
	public virtual byte[] GetSecKeyData() {
		return secKeyData;
	}

	/*
	 * @return int
	 */
	public virtual int Version {
		get {
			return version;
		}
	}

	/*
	 * Return the AEAD algorithm tag.
	 * V5 packet only.
	 *
	 * @return aead algorithm
	 */
	public virtual global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag AeadAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm);
		}
	}

	/*
	 * Return the IV for the AEAD mode. This is also called nonce.
	 * V5 packet only.
	 *
	 * @return iv
	 */
	public virtual byte[] GetIV() {
		return iv;
	}

	/*
	 * Return the authentication tag for the AEAD mode.
	 * V5 packet only.
	 *
	 * @return AEAD auth tag
	 */
	public virtual byte[] GetAuthTag() {
		return authTag;
	}

	public virtual byte[] GetAAData() {
		return CreateAAData(Version, ((int)EncAlgorithm), ((int)AeadAlgorithm));
	}

	public static byte[] CreateAAData(int version, int encAlgorithm, int aeadAlgorithm) {
		byte[] aaData = new byte[4];
		aaData[0] = unchecked((byte)(0xC0 | IPacketTags.SYMMETRIC_KEY_ENC_SESSION));
		aaData[1] = (byte)(version & 0xff);
		aaData[2] = (byte)(encAlgorithm & 0xff);
		aaData[3] = (byte)(aeadAlgorithm & 0xff);
		return aaData;
	}

	public override void Encode(BcpgOutputStream @out) {
		PacketFormat packetFormat = version > 4 ? PacketFormat.Current : PacketFormat.Roundtrip;
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, packetFormat);
		pOut.Write(version);
		switch (version) {
		case Version4:
			{
				pOut.Write(encAlgorithm);
				s2k.Encode(pOut);
				if (secKeyData != null && secKeyData.Length > 0) {
					pOut.Write(secKeyData);
				}
				break;
			}
		case Version5:
			{
				pOut.Write(encAlgorithm);
				pOut.Write(aeadAlgorithm);
				s2k.Encode(pOut);
				pOut.Write(iv);
				if (secKeyData != null && secKeyData.Length > 0) {
					pOut.Write(secKeyData);
				}
				pOut.Write(authTag);
				break;
			}
		case Version6:
			{
				byte[] s2kEncoded = s2k.GetEncoded();
				int count = 1 + 1 + 1 + s2kEncoded.Length + iv.Length;
				// len of 5 following fields
				pOut.Write(count);
				pOut.Write(encAlgorithm);
				pOut.Write(aeadAlgorithm);
				pOut.Write(s2kEncoded.Length);
				pOut.Write(s2kEncoded);
				pOut.Write(iv);
				if (secKeyData != null && secKeyData.Length > 0) {
					pOut.Write(secKeyData);
				}
				pOut.Write(authTag);
				break;
			}
		default:
			throw new System.InvalidOperationException();
		}
		pOut.Close();
		@out.WritePacket(HasNewPacketFormat, IPacketTags.SYMMETRIC_KEY_ENC_SESSION, bOut.ToByteArray());
	}
}
