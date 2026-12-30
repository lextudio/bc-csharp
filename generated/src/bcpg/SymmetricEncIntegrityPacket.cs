namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * A symmetric key encrypted packet with an associated integrity check code.
 */
public partial class SymmetricEncIntegrityPacket : InputStreamPacket, IBcpgHeaderObject {
	/*
	 * Version 1 SEIPD packet.
	 * Used only with {@link SymmetricKeyEncSessionPacket#VERSION_4} or {@link PublicKeyEncSessionPacket#VERSION_3}.
	 */
	public const int Version1 = 1;

	/*
	 * Version 2 SEIPD packet.
	 * Used only with {@link SymmetricKeyEncSessionPacket#VERSION_6} or {@link PublicKeyEncSessionPacket#VERSION_6}.
	 */
	public const int Version2 = 2;

	internal int version;

	// V1, V2
	internal int cipherAlgorithm;

	// V2
	internal int aeadAlgorithm;

	// V2
	internal int chunkSize;

	// V2
	internal byte[] salt;

	// V2
	internal SymmetricEncIntegrityPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal SymmetricEncIntegrityPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.SYM_ENC_INTEGRITY_PRO, newPacketFormat) {
		version = @in.Read();
		// V2 packet has additional fields
		if (version == Version2) {
			cipherAlgorithm = @in.Read();
			aeadAlgorithm = @in.Read();
			chunkSize = @in.Read();
			// RFC 9580 sec. 5.13.2: the chunk size octet encodes a chunk length of
			// 2^(chunkSize + 6) bytes, which the AEAD decryptor allocates up front. Cap it at the
			// same ceiling as the v5 AEADEncDataPacket (16 -> 4 MiB) so an oversized value from an
			// untrusted packet cannot drive a multi-hundred-MiB allocation (chunkSize 24 -> 1 GiB) or,
			// once the (int) cast wraps negative, a NegativeArraySizeException, on decrypt.
			if (chunkSize < 0 || chunkSize > 16) {
				throw new MalformedPacketException("chunkSize out of range");
			}
			salt = new byte[32];
			if (@in.ReadInto(salt) != salt.Length) {
				throw new System.IO.EndOfStreamException("Premature end of stream.");
			}
		}
	}

	/*
	 * @deprecated use createVersion1Packet()
	 */
	public SymmetricEncIntegrityPacket() : base(null, IPacketTags.SYM_ENC_INTEGRITY_PRO) {
		version = Version1;
	}

	private SymmetricEncIntegrityPacket(int version, int algorithm, int aeadAlgorithm, int chunkSize, byte[] salt) : base(null, IPacketTags.SYM_ENC_INTEGRITY_PRO) {
		this.version = version;
		this.cipherAlgorithm = algorithm;
		this.aeadAlgorithm = aeadAlgorithm;
		this.chunkSize = chunkSize;
		this.salt = Arrays.Clone(salt);
	}

	public static SymmetricEncIntegrityPacket CreateVersion1Packet() {
		return new SymmetricEncIntegrityPacket();
	}

	public static SymmetricEncIntegrityPacket CreateVersion2Packet(int algorithm, int aeadAlgorithm, int chunkSize, byte[] salt) {
		return new SymmetricEncIntegrityPacket(Version2, algorithm, aeadAlgorithm, chunkSize, salt);
	}

	public virtual int Version {
		get {
			return version;
		}
	}

	public virtual int GetType() {
		return IPacketTags.SYM_ENC_INTEGRITY_PRO;
	}

	public virtual void Encode(BcpgOutputStream bcpgOut) {
		bcpgOut.Write(Version);
		if (version == Version2) {
			bcpgOut.Write(cipherAlgorithm);
			bcpgOut.Write(aeadAlgorithm);
			bcpgOut.Write(chunkSize);
			bcpgOut.Write(salt);
		}
	}

	/*
	 * Return the cipher algorithm.
	 * V2 SEIPD packet only.
	 *
	 * @return cipher algorithm
	 */
	public virtual int GetCipherAlgorithm() {
		return cipherAlgorithm;
	}

	/*
	 * Return the AEAD algorithm.
	 * V2 SEIPD packet only.
	 *
	 * @return AEAD algorithm
	 */
	public virtual int GetAeadAlgorithm() {
		return aeadAlgorithm;
	}

	/*
	 * Return the chunksize for the AEAD construction.
	 * V2 SEIPD packet only.
	 *
	 * @return chunksize
	 */
	public virtual int GetChunkSize() {
		return chunkSize;
	}

	/*
	 * Return the AEAD additional authenticated data, which is also used as HKDF info.
	 * V2 SEIPD packet only.
	 *
	 * @return aadata
	 */
	public virtual byte[] GetAAData() {
		return CreateAAData(Version, GetCipherAlgorithm(), GetAeadAlgorithm(), GetChunkSize());
	}

	public static byte[] CreateAAData(int version, int cipherAlgorithm, int aeadAlgorithm, int chunkSize) {
		return new byte[] { unchecked((byte)(0xC0 | IPacketTags.SYM_ENC_INTEGRITY_PRO)), (byte)(version & 0xff), (byte)(cipherAlgorithm & 0xff), (byte)(aeadAlgorithm & 0xff), (byte)(chunkSize & 0xff) };
	}

	/*
	 * Return the salt used to derive the message key.
	 * V2 SEIPD packet only.
	 *
	 * @return salt
	 */
	public virtual byte[] GetSalt() {
		return Arrays.CopyOf(salt, salt.Length);
	}
}
