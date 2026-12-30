namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/*
 * basic packet for a PGP public key
 */
public partial class PublicKeyEncSessionPacket : ContainedPacket, IPublicKeyAlgorithmTags {
	/*
	 * Version 3 PKESK packet.
	 * Used only with {@link SymmetricEncIntegrityPacket#VERSION_1 V1 SEIPD} or {@link SymmetricEncDataPacket SED} packets.
	 */
	public const int Version3 = 3;

	/*
	 * Version 6 PKESK packet.
	 * Used only with {@link SymmetricEncIntegrityPacket#VERSION_2 V2 SEIPD} packets.
	 */
	public const int Version6 = 6;

	private int version;

	// v3, v6
	private long keyID;

	// v3
	private int algorithm;

	// v3, v6
	private byte[][] data;

	// v3, v6
	private int keyVersion;

	// v6
	private byte[] keyFingerprint;

	// v6
	internal PublicKeyEncSessionPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal PublicKeyEncSessionPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.PUBLIC_KEY_ENC_SESSION, newPacketFormat) {
		version = @in.Read();
		if (version == Version3) {
			keyID = StreamUtilities.ReadKeyID(@in);
		}
		else if (version == Version6) {
			int keyInfoLen = @in.Read();
			if (keyInfoLen < 0) {
				throw new MalformedPacketException("Key Info Length cannot be negative: " + keyInfoLen);
			}
			if (keyInfoLen == 0) {
				// anon recipient
				keyVersion = 0;
				keyFingerprint = new byte[0];
				keyID = 0L;
			}
			else {
				keyVersion = @in.Read();
				keyFingerprint = new byte[keyInfoLen - 1];
				@in.ReadFully(keyFingerprint);
				// Derived key-ID from fingerprint
				// TODO: Replace with getKeyIdentifier
				try {
					if (keyVersion == PublicKeyPacket.Version4) {
						keyID = FingerprintUtilities.KeyIDFromV4Fingerprint(keyFingerprint);
					}
					else {
						keyID = FingerprintUtilities.KeyIDFromV6Fingerprint(keyFingerprint);
					}
				}
				catch (System.ArgumentException e) {
					throw new MalformedPacketException("Malformed fingerprint encoding.", e);
				}
			}
		}
		else {
			throw new UnsupportedPacketVersionException("Unsupported PGP public key encrypted session key packet version encountered: " + version);
		}
		// common between v3 and v6
		algorithm = @in.Read();
		switch (algorithm) {
		case IPublicKeyAlgorithmTags.RSA_ENCRYPT:
		case IPublicKeyAlgorithmTags.RSA_GENERAL:
			data = new byte[1][];
			data[0] = (new MPInteger(@in)).GetEncoded();
			break;
		case IPublicKeyAlgorithmTags.ELGAMAL_ENCRYPT:
		case IPublicKeyAlgorithmTags.ELGAMAL_GENERAL:
			data = new byte[2][];
			data[0] = (new MPInteger(@in)).GetEncoded();
			data[1] = (new MPInteger(@in)).GetEncoded();
			break;
		case IPublicKeyAlgorithmTags.ECDH:
		case IPublicKeyAlgorithmTags.X448:
		case IPublicKeyAlgorithmTags.X25519:
		case IPublicKeyAlgorithmTags.MLKEM768_X25519:
		case IPublicKeyAlgorithmTags.MLKEM1024_X448:
			// the ML-KEM composites (RFC 9980 sec. 4.3.1) follow the X25519/X448 layout: fixed-length
			// ciphertexts, a one-octet length, the symmetric algorithm octet in a v3 packet, the wrapped key
			data = new byte[1][];
			data[0] = Streams.ReadAll(@in);
			break;
		default:
			throw new System.IO.IOException("unknown PGP public key algorithm encountered");
		}
	}

	/*
	 * Create a new V3 PKESK packet.
	 *
	 * @param keyID     ID of the recipient key, 0 for anonymous
	 * @param algorithm public key algorithm
	 * @param data      session data
	 */
	public PublicKeyEncSessionPacket(long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag algorithm, byte[][] data) : base(IPacketTags.PUBLIC_KEY_ENC_SESSION) {
		int algorithm_ = ((int)algorithm);
		this.version = Version3;
		this.keyID = keyID;
		this.algorithm = algorithm_;
		this.data = new byte[data.Length][];
		for (int i = 0; i != data.Length; i++) {
			this.data[i] = Arrays.Clone(data[i]);
		}
	}

	/*
	 * Create a new V6 PKESK packet.
	 *
	 * @param keyVersion     version of the key
	 * @param keyFingerprint fingerprint of the key
	 * @param algorithm      public key algorithm
	 * @param data           session data
	 */
	public PublicKeyEncSessionPacket(int keyVersion, byte[] keyFingerprint, int algorithm, byte[][] data) : base(IPacketTags.PUBLIC_KEY_ENC_SESSION) {
		this.version = Version6;
		this.keyVersion = keyVersion;
		this.keyFingerprint = Arrays.Clone(keyFingerprint);
		this.algorithm = algorithm;
		this.data = new byte[data.Length][];
		for (int i = 0; i < data.Length; i++) {
			this.data[i] = Arrays.Clone(data[i]);
		}
	}

	/*
	 * Create a new V3 PKESK packet.
	 *
	 * @param keyID     ID of the recipient key, 0 for anonymous
	 * @param algorithm public key algorithm
	 * @param data      session data
	 */
	public static PublicKeyEncSessionPacket CreateV3PKESKPacket(long keyID, int algorithm, byte[][] data) {
		return new PublicKeyEncSessionPacket(keyID, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(algorithm), data);
	}

	/*
	 * Create a new V6 PKESK packet.
	 *
	 * @param keyVersion     version of the key
	 * @param keyFingerprint fingerprint of the key
	 * @param algorithm      public key algorithm
	 * @param data           session data
	 */
	public static PublicKeyEncSessionPacket CreateV6PKESKPacket(int keyVersion, byte[] keyFingerprint, int algorithm, byte[][] data) {
		return new PublicKeyEncSessionPacket(keyVersion, keyFingerprint, algorithm, data);
	}

	/*
	 * Return the version of this PKESK packet.
	 *
	 * @return version
	 */
	public virtual int Version {
		get {
			return version;
		}
	}

	/*
	 * Return the id of the recipient key.
	 * V3 PKESK only. TODO: Add conversion from fingerprint to key-id for V6 PKESK?
	 *
	 * @return key id
	 */
	public virtual long KeyId {
		get {
			return keyID;
		}
	}

	/*
	 * Return the fingerprint of the recipient key.
	 * If the recipient key is anonymous, this method returns an empty array.
	 * V6 PKESK packet only.
	 *
	 * @return key fingerprint
	 */
	public virtual byte[] GetKeyFingerprint() {
		return Arrays.Clone(keyFingerprint);
	}

	/*
	 * Return the version number of the recipient key.
	 * If the recipient key is anonymous, this method returns 0.
	 * V6 PKESK packet only.
	 *
	 * @return key version
	 */
	public virtual int GetKeyVersion() {
		return keyVersion;
	}

	/*
	 * Return the public key algorithm of the recipient key.
	 *
	 * @return public key algorithm
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(algorithm);
		}
	}

	public virtual byte[][] GetEncSessionKey() {
		return data;
	}

	public override void Encode(BcpgOutputStream @out) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut);
		pOut.Write(version);
		if (version == Version3) {
			StreamUtilities.WriteKeyID(pOut, keyID);
		}
		else if (version == Version6) {
			if (keyFingerprint.Length != 0) {
				pOut.Write(keyFingerprint.Length + 1);
				pOut.Write(keyVersion);
				pOut.Write(keyFingerprint);
			}
			else {
				pOut.Write(0);
			}
		}
		pOut.Write(algorithm);
		for (int i = 0; i != data.Length; i++) {
			pOut.Write(data[i]);
		}
		pOut.Close();
		@out.WritePacket(HasNewPacketFormat, IPacketTags.PUBLIC_KEY_ENC_SESSION, bOut.ToByteArray());
	}
}
