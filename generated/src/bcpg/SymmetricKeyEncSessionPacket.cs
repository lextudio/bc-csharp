namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic type for a symmetric encrypted session key packet</summary>
public partial class SymmetricKeyEncSessionPacket : ContainedPacket {
	/// <summary>
	/// Version 4 SKESK packet.
	/// Used only with <see cref="SymmetricEncIntegrityPacket.Version1">V1 SEIPD</see> or <see cref="SymmetricEncDataPacket">SED</see> packets.
	/// </summary>
	public const int Version4 = 4;

	/// <summary>
	/// Version 5 SKESK packet.
	/// LibrePGP only.
	/// Used only with <see cref="AeadEncDataPacket">AED</see> packets.
	/// </summary>
	public const int Version5 = 5;

	/// <summary>
	/// Version 6 SKESK packet.
	/// Used only with <see cref="SymmetricEncIntegrityPacket.Version2">V2 SEIPD</see> packets.
	/// </summary>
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

	public SymmetricKeyEncSessionPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.SymmetricKeyEncSession, newPacketFormat) {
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

	/// <summary>Create a v4 SKESK packet.</summary>
	/// <param name="encAlgorithm">symmetric encryption algorithm</param>
	/// <param name="s2k">s2k</param>
	/// <param name="secKeyData">encrypted session key</param>
	/// <remarks>Deprecated. use <see cref="SymmetricKeyEncSessionPacket.CreateV4Packet"/> instead</remarks>
	public SymmetricKeyEncSessionPacket(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData) : base(IPacketTags.SymmetricKeyEncSession) {
		int encAlgorithm_ = ((int)encAlgorithm);
		this.version = Version4;
		this.encAlgorithm = encAlgorithm_;
		this.aeadAlgorithm = 0;
		this.s2k = s2k;
		this.secKeyData = secKeyData;
	}

	/// <summary>Create a v5 or v6 SKESK packet.</summary>
	/// <param name="encAlgorithm">symmetric encryption algorithm</param>
	/// <param name="aeadAlgorithm">aead algorithm</param>
	/// <param name="iv">initialization vector</param>
	/// <param name="s2k">s2k specifier</param>
	/// <param name="secKeyData">encrypted session key</param>
	/// <param name="authTag">authentication tag</param>
	private SymmetricKeyEncSessionPacket(int version, int encAlgorithm, int aeadAlgorithm, byte[] iv, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData, byte[] authTag) : base(IPacketTags.SymmetricKeyEncSession) {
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

	/// <summary>Create a v4 SKESK packet.</summary>
	/// <param name="encAlgorithm">symmetric encryption algorithm</param>
	/// <param name="s2k">s2k specifier</param>
	/// <param name="secKeyData">encrypted session key</param>
	public static SymmetricKeyEncSessionPacket CreateV4Packet(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
		return new SymmetricKeyEncSessionPacket((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm_), s2k, secKeyData);
	}

	/// <summary>Create a v5 SKESK packet.</summary>
	/// <param name="encAlgorithm">symmetric encryption algorithm</param>
	/// <param name="aeadAlgorithm">aead algorithm</param>
	/// <param name="iv">initialization vector</param>
	/// <param name="s2k">s2k specifier</param>
	/// <param name="secKeyData">encrypted session key</param>
	/// <param name="authTag">authentication tag</param>
	public static SymmetricKeyEncSessionPacket CreateV5Packet(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, byte[] iv, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData, byte[] authTag) {
		int encAlgorithm_ = ((int)encAlgorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
		return new SymmetricKeyEncSessionPacket(Version5, encAlgorithm_, aeadAlgorithm_, iv, s2k, secKeyData, authTag);
	}

	/// <summary>Create a v6 SKESK packet.</summary>
	/// <param name="encAlgorithm">symmetric encryption algorithm</param>
	/// <param name="aeadAlgorithm">aead algorithm</param>
	/// <param name="s2k">s2k specifier</param>
	/// <param name="iv">initialization vector</param>
	/// <param name="secKeyData">encrypted session key</param>
	/// <param name="authTag">authentication tag</param>
	public static SymmetricKeyEncSessionPacket CreateV6Packet(global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, byte[] iv, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] secKeyData, byte[] authTag) {
		int encAlgorithm_ = ((int)encAlgorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
		return new SymmetricKeyEncSessionPacket(Version6, encAlgorithm_, aeadAlgorithm_, iv, s2k, secKeyData, authTag);
	}

	/// <returns>int</returns>
	public virtual global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag EncAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(encAlgorithm);
		}
	}

	/// <returns>S2K</returns>
	public virtual global::Org.BouncyCastle.Bcpg.S2k S2k {
		get {
			return s2k;
		}
	}

	/// <value>byte[]</value>
	public virtual byte[] SecKeyData {
		get {
			return secKeyData;
		}
	}

	/// <returns>int</returns>
	public virtual int Version {
		get {
			return version;
		}
	}

	/// <summary>
	/// Return the AEAD algorithm tag.
	/// V5 packet only.
	/// </summary>
	/// <returns>aead algorithm</returns>
	public virtual global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag AeadAlgorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(aeadAlgorithm);
		}
	}

	/// <summary>
	/// Return the IV for the AEAD mode. This is also called nonce.
	/// V5 packet only.
	/// </summary>
	/// <value>iv</value>
	public virtual byte[] IV {
		get {
			return iv;
		}
	}

	/// <summary>
	/// Return the authentication tag for the AEAD mode.
	/// V5 packet only.
	/// </summary>
	/// <value>AEAD auth tag</value>
	public virtual byte[] AuthTag {
		get {
			return authTag;
		}
	}

	public virtual byte[] AAData {
		get {
			return CreateAAData(Version, ((int)EncAlgorithm), ((int)AeadAlgorithm));
		}
	}

	public static byte[] CreateAAData(int version, int encAlgorithm, int aeadAlgorithm) {
		byte[] aaData = new byte[4];
		aaData[0] = unchecked((byte)(0xC0 | IPacketTags.SymmetricKeyEncSession));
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
		@out.WritePacket(HasNewPacketFormat, IPacketTags.SymmetricKeyEncSession, bOut.ToByteArray());
	}
}
