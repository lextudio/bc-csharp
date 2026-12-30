namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PublicKeyEncSessionPacket = Org.BouncyCastle.Bcpg.PublicKeyEncSessionPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/*
 * A public key encrypted data object.
 */
public partial class PgpPublicKeyEncryptedData : PgpEncryptedData {
	internal PublicKeyEncSessionPacket keyData;

	internal PgpPublicKeyEncryptedData(PublicKeyEncSessionPacket keyData, InputStreamPacket encData) : base(encData) {
		this.keyData = keyData;
	}

	private bool ConfirmCheckSum(byte[] sessionInfo) {
		int check = 0;
		for (int i = 1; i != sessionInfo.Length - 2; i++) {
			check += sessionInfo[i] & 0xff;
		}
		return (sessionInfo[sessionInfo.Length - 2] == (byte)(check >> 8)) && (sessionInfo[sessionInfo.Length - 1] == (byte)check);
	}

	/*
	 * Return the keyID for the key used to encrypt the data.
	 *
	 * @return long
	 * @deprecated use {@link #getKeyIdentifier()} instead
	 */
	public virtual long KeyId {
		get {
			return keyData.KeyId;
		}
	}

	/*
	 * Return a {@link KeyIdentifier} for the key used to encrypt the data.
	 *
	 * @return key identifier
	 */
	public virtual KeyIdentifier GetKeyIdentifier() {
		return new KeyIdentifier(keyData.GetKeyFingerprint(), keyData.KeyId);
	}

	/*
	 * Return the symmetric key algorithm required to decrypt the data protected by this object.
	 *
	 * @param dataDecryptorFactory decryptor factory to use to recover the session data.
	 * @return the identifier of the {@link SymmetricKeyAlgorithmTags encryption algorithm} used to
	 * encrypt this object.
	 * @throws PGPException if the session data cannot be recovered.
	 */
	public virtual int GetSymmetricAlgorithm(IPublicKeyDataDecryptorFactory dataDecryptorFactory) {
		if (keyData.Version == PublicKeyEncSessionPacket.Version3) {
			byte[] plain = dataDecryptorFactory.RecoverSessionData(keyData, encData);
			// symmetric cipher algorithm is stored in first octet of session data
			return (sbyte)plain[0];
		}
		else if (keyData.Version == PublicKeyEncSessionPacket.Version6) {
			// PKESK v6 stores the cipher algorithm in the SEIPD v2 packet fields.
			return ((SymmetricEncIntegrityPacket)encData).GetCipherAlgorithm();
		}
		else {
			throw new UnsupportedPacketVersionException("Unsupported packet version: " + keyData.Version);
		}
	}

	/*
	 * Return the symmetric session key required to decrypt the data protected by this object.
	 *
	 * @param dataDecryptorFactory decryptor factory to use to recover the session data.
	 * @return session key used to decrypt the data protected by this object
	 * @throws PGPException if the session data cannot be recovered.
	 */
	public virtual PgpSessionKey GetSessionKey(IPublicKeyDataDecryptorFactory dataDecryptorFactory) {
		byte[] sessionInfo = dataDecryptorFactory.RecoverSessionData(keyData, encData);
		// Confirm and discard checksum
		if (ContainsChecksum(((int)keyData.Algorithm))) {
			if (!ConfirmCheckSum(sessionInfo)) {
				throw new PgpException("Key checksum failed.");
			}
			sessionInfo = Arrays.CopyOf(sessionInfo, sessionInfo.Length - 2);
		}
		byte[] sessionKey = Arrays.CopyOfRange(sessionInfo, 1, sessionInfo.Length);
		int algorithm;
		// OCB (LibrePGP v5 style AEAD)
		if (encData is AeadEncDataPacket) {
			algorithm = (sbyte)((AeadEncDataPacket)encData).Algorithm;
		}
		else if (encData is SymmetricEncIntegrityPacket) {
			SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)encData;
			if (seipd.Version == SymmetricEncIntegrityPacket.Version1) {
				algorithm = (sbyte)sessionInfo[0];
			}
			else if (seipd.Version == SymmetricEncIntegrityPacket.Version2) {
				algorithm = seipd.GetCipherAlgorithm();
			}
			else {
				throw new UnsupportedPacketVersionException("Unsupported SEIPD packet version: " + seipd.Version);
			}
		}
		else {
			algorithm = (sbyte)sessionInfo[0];
		}
		return new PgpSessionKey(algorithm & 0xff, sessionKey);
	}

	private bool ContainsChecksum(int algorithm) {
		// X25519, X448 and the RFC 9980 ML-KEM composites wrap the bare session key, without checksum
		return algorithm != IPublicKeyAlgorithmTags.X25519 && algorithm != IPublicKeyAlgorithmTags.X448 && algorithm != IPublicKeyAlgorithmTags.MLKEM768_X25519 && algorithm != IPublicKeyAlgorithmTags.MLKEM1024_X448;
	}

	/*
	 * Open an input stream which will provide the decrypted data protected by this object.
	 *
	 * @param dataDecryptorFactory decryptor factory to use to recover the session data and provide the stream.
	 * @return the resulting input stream
	 * @throws PGPException if the session data cannot be recovered or the stream cannot be created.
	 */
	public virtual InputStream GetDataStream(IPublicKeyDataDecryptorFactory dataDecryptorFactory) {
		return GetDataStream(dataDecryptorFactory, GetSessionKey(dataDecryptorFactory));
	}

	/*
	 * @deprecated will be removed in 1.74, use PGPEncryptedDataList.extractSessionKeyEncryptedData() and then apply the dataDecryptorFactory.
	 */
	public virtual InputStream GetDataStream(ISessionKeyDataDecryptorFactory dataDecryptorFactory) {
		return GetDataStream(dataDecryptorFactory, dataDecryptorFactory.GetSessionKey());
	}

	/*
	 * Open an input stream which will provide the decrypted data protected by this object.
	 *
	 * @param dataDecryptorFactory decryptor factory to use to recover the session data and provide the stream.
	 * @param sessionKey           the session key for the stream.
	 * @return the resulting input stream
	 * @throws PGPException if the session data cannot be recovered or the stream cannot be created.
	 */
	private InputStream GetDataStream(IPgpDataDecryptorFactory dataDecryptorFactory, PgpSessionKey sessionKey) {
		if (sessionKey.GetAlgorithm() == ISymmetricKeyAlgorithmTags.NULL) {
			return Org.BouncyCastle.Sharpen.InputStream.From(GetInputStream());
		}
		try {
			InputStream encIn = Org.BouncyCastle.Sharpen.InputStream.From(GetInputStream());
			// OpenPGP V5 style AEAD
			if (encData is AeadEncDataPacket) {
				AeadEncDataPacket aeadData = (AeadEncDataPacket)encData;
				if ((sbyte)aeadData.Algorithm != sessionKey.GetAlgorithm()) {
					throw new PgpException("session key and AEAD algorithm mismatch");
				}
				IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(aeadData, sessionKey);
				encStream = dataDecryptor.GetInputStream(encIn);
			}
			else {
				if (encData is SymmetricEncIntegrityPacket) {
					SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)encData;
					// SEIPD v1 (OpenPGP v4)
					if (seipd.Version == SymmetricEncIntegrityPacket.Version1) {
						IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(true, sessionKey.GetAlgorithm(), sessionKey.GetKey());
						ProcessSymmetricEncIntegrityPacketDataStream(true, dataDecryptor, encIn, false);
					}
					else {
						IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(seipd, sessionKey);
						encStream = dataDecryptor.GetInputStream(encIn);
					}
				}
				else {
					IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(false, sessionKey.GetAlgorithm(), sessionKey.GetKey());
					ProcessSymmetricEncIntegrityPacketDataStream(false, dataDecryptor, encIn, false);
				}
				//
				// some versions of PGP appear to produce 0 for the extra
				// bytes rather than repeating the two previous bytes
				//
				/*
				 * Commented out in the light of the oracle attack.
				if (iv[iv.length - 2] != (byte)v1 && v1 != 0)
				{
				throw new PGPDataValidationException("data check failed.");
				}

				if (iv[iv.length - 1] != (byte)v2 && v2 != 0)
				{
				throw new PGPDataValidationException("data check failed.");
				}
				 */
			}
			return encStream;
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception starting decryption", e);
		}
	}

	public override global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)keyData.Algorithm));
		}
	}

	public override int Version {
		get {
			return keyData.Version;
		}
	}
}
