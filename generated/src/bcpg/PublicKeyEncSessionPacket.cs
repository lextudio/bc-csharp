namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>basic packet for a PGP public key</summary>
public partial class PublicKeyEncSessionPacket : ContainedPacket, IPublicKeyAlgorithmTags {
	/// <summary>
	/// Version 3 PKESK packet.
	/// Used only with <see cref="SymmetricEncIntegrityPacket.Version1">V1 SEIPD</see> or <see cref="SymmetricEncDataPacket">SED</see> packets.
	/// </summary>
	public const int Version3 = 3;

	/// <summary>
	/// Version 6 PKESK packet.
	/// Used only with <see cref="SymmetricEncIntegrityPacket.Version2">V2 SEIPD</see> packets.
	/// </summary>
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

	internal PublicKeyEncSessionPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.PublicKeyEncSession, newPacketFormat) {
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
		case IPublicKeyAlgorithmTags.RsaEncrypt:
		case IPublicKeyAlgorithmTags.RsaGeneral:
			data = new byte[1][];
			data[0] = (new MPInteger(@in)).GetEncoded();
			break;
		case IPublicKeyAlgorithmTags.ElgamalEncrypt:
		case IPublicKeyAlgorithmTags.ElgamalGeneral:
			data = new byte[2][];
			data[0] = (new MPInteger(@in)).GetEncoded();
			data[1] = (new MPInteger(@in)).GetEncoded();
			break;
		case IPublicKeyAlgorithmTags.Ecdh:
		case IPublicKeyAlgorithmTags.X448:
		case IPublicKeyAlgorithmTags.X25519:
		case IPublicKeyAlgorithmTags.Mlkem768X25519:
		case IPublicKeyAlgorithmTags.Mlkem1024X448:
			// the ML-KEM composites (RFC 9980 sec. 4.3.1) follow the X25519/X448 layout: fixed-length
			// ciphertexts, a one-octet length, the symmetric algorithm octet in a v3 packet, the wrapped key
			data = new byte[1][];
			data[0] = Streams.ReadAll(@in);
			break;
		default:
			throw new System.IO.IOException("unknown PGP public key algorithm encountered");
		}
	}

	/// <summary>Create a new V3 PKESK packet.</summary>
	/// <param name="keyID">ID of the recipient key, 0 for anonymous</param>
	/// <param name="algorithm">public key algorithm</param>
	/// <param name="data">session data</param>
	public PublicKeyEncSessionPacket(long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag algorithm, byte[][] data) : base(IPacketTags.PublicKeyEncSession) {
		int algorithm_ = ((int)algorithm);
		this.version = Version3;
		this.keyID = keyID;
		this.algorithm = algorithm_;
		this.data = new byte[data.Length][];
		for (int i = 0; i != data.Length; i++) {
			this.data[i] = Arrays.Clone(data[i]);
		}
	}

	/// <summary>Create a new V6 PKESK packet.</summary>
	/// <param name="keyVersion">version of the key</param>
	/// <param name="keyFingerprint">fingerprint of the key</param>
	/// <param name="algorithm">public key algorithm</param>
	/// <param name="data">session data</param>
	public PublicKeyEncSessionPacket(int keyVersion, byte[] keyFingerprint, int algorithm, byte[][] data) : base(IPacketTags.PublicKeyEncSession) {
		this.version = Version6;
		this.keyVersion = keyVersion;
		this.keyFingerprint = Arrays.Clone(keyFingerprint);
		this.algorithm = algorithm;
		this.data = new byte[data.Length][];
		for (int i = 0; i < data.Length; i++) {
			this.data[i] = Arrays.Clone(data[i]);
		}
	}

	/// <summary>Create a new V3 PKESK packet.</summary>
	/// <param name="keyID">ID of the recipient key, 0 for anonymous</param>
	/// <param name="algorithm">public key algorithm</param>
	/// <param name="data">session data</param>
	public static PublicKeyEncSessionPacket CreateV3PKESKPacket(long keyID, int algorithm, byte[][] data) {
		return new PublicKeyEncSessionPacket(keyID, (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(algorithm), data);
	}

	/// <summary>Create a new V6 PKESK packet.</summary>
	/// <param name="keyVersion">version of the key</param>
	/// <param name="keyFingerprint">fingerprint of the key</param>
	/// <param name="algorithm">public key algorithm</param>
	/// <param name="data">session data</param>
	public static PublicKeyEncSessionPacket CreateV6PKESKPacket(int keyVersion, byte[] keyFingerprint, int algorithm, byte[][] data) {
		return new PublicKeyEncSessionPacket(keyVersion, keyFingerprint, algorithm, data);
	}

	/// <summary>Return the version of this PKESK packet.</summary>
	/// <returns>version</returns>
	public virtual int Version {
		get {
			return version;
		}
	}

	/// <summary>
	/// Return the id of the recipient key.
	/// V3 PKESK only. TODO: Add conversion from fingerprint to key-id for V6 PKESK?
	/// </summary>
	/// <returns>key id</returns>
	public virtual long KeyId {
		get {
			return keyID;
		}
	}

	/// <summary>
	/// Return the fingerprint of the recipient key.
	/// If the recipient key is anonymous, this method returns an empty array.
	/// V6 PKESK packet only.
	/// </summary>
	/// <value>key fingerprint</value>
	public virtual byte[] KeyFingerprint {
		get {
			return Arrays.Clone(keyFingerprint);
		}
	}

	/// <summary>
	/// Return the version number of the recipient key.
	/// If the recipient key is anonymous, this method returns 0.
	/// V6 PKESK packet only.
	/// </summary>
	/// <value>key version</value>
	public virtual int KeyVersion {
		get {
			return keyVersion;
		}
	}

	/// <summary>Return the public key algorithm of the recipient key.</summary>
	/// <returns>public key algorithm</returns>
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.PublicKeyAlgorithmTag)(algorithm);
		}
	}

	public virtual byte[][] EncSessionKey {
		get {
			return data;
		}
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
		@out.WritePacket(HasNewPacketFormat, IPacketTags.PublicKeyEncSession, bOut.ToByteArray());
	}
}
