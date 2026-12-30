namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using SymmetricEncDataPacket = Org.BouncyCastle.Bcpg.SymmetricEncDataPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using SymmetricKeyEncSessionPacket = Org.BouncyCastle.Bcpg.SymmetricKeyEncSessionPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/*
 * A password based encryption object.
 * <p>
 * PBE encrypted data objects can be {@link #getDataStream(PBEDataDecryptorFactory) decrypted }
 * using a {@link PBEDataDecryptorFactory}.
 * </p>
 */
public partial class PgpPbeEncryptedData : PgpSymmetricKeyEncryptedData {
	internal SymmetricKeyEncSessionPacket keyData;

	/*
	 * Construct a PBE encrypted data object.
	 *
	 * @param keyData the PBE key data packet associated with the encrypted data in the PGP object
	 *                stream.
	 * @param encData the encrypted data.
	 */
	internal PgpPbeEncryptedData(SymmetricKeyEncSessionPacket keyData, InputStreamPacket encData) : base(encData) {
		this.keyData = keyData;
		EnforceConstraints(keyData, encData);
	}

	private static void EnforceConstraints(SymmetricKeyEncSessionPacket keyData, InputStreamPacket encData) {
		switch (keyData.Version) {
		case SymmetricKeyEncSessionPacket.Version4:
			if (encData is SymmetricEncDataPacket) {
				return;
			}
			if (encData is SymmetricEncIntegrityPacket) {
				SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)encData;
				if (seipd.Version == SymmetricEncIntegrityPacket.Version1) {
					return;
				}
				// V2 SEIPD cannot be preceded by V4 SKESK
				throw new System.ArgumentException("Version 4 SKESK cannot precede SEIPD of version " + seipd.Version);
			}
			goto case SymmetricKeyEncSessionPacket.Version5;
		case SymmetricKeyEncSessionPacket.Version5:
			// https://www.ietf.org/archive/id/draft-koch-openpgp-2015-rfc4880bis-01.html does not state any constraints
			break;
		case SymmetricKeyEncSessionPacket.Version6:
			// V6 SKESK MUST be followed by v2 SEIPD
			if (!(encData is SymmetricEncIntegrityPacket)) {
				throw new System.ArgumentException("Version 6 SKESK MUST be followed only by SEIPD version 2");
			}
			SymmetricEncIntegrityPacket seipd_1 = (SymmetricEncIntegrityPacket)encData;
			if (seipd_1.Version != SymmetricEncIntegrityPacket.Version2) {
				throw new System.ArgumentException("Version 6 SKESK MUST be followed only by SEIPD version 2");
			}
			break;
		}
		if (encData is SymmetricEncDataPacket) {
			if (keyData.Version != SymmetricKeyEncSessionPacket.Version4) {
				throw new System.ArgumentException("Version of SKESK packet preceding a SED packet can only be 4.");
			}
		}
		if (encData is SymmetricEncIntegrityPacket) {
			SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)encData;
			if (keyData.Version == SymmetricKeyEncSessionPacket.Version4 && seipd.Version != SymmetricEncIntegrityPacket.Version1) {
				throw new System.ArgumentException("Version 4 SKESK can only precede version 1 SEIPD.");
			}
			if (keyData.Version == SymmetricKeyEncSessionPacket.Version6 && seipd.Version == SymmetricEncIntegrityPacket.Version1) {
				throw new System.ArgumentException("Version 6 SKESK packet MUST NOT precede a V1 SEIPD packet.");
			}
		}
	}

	public override int Version {
		get {
			return keyData.Version;
		}
	}

	/*
	 * Symmetric-key algorithm used by this object to protect the session key
	 * ({@link #getSymmetricAlgorithm(PBEDataDecryptorFactory)} with.
	 *
	 * @return password-based encryption algorithm identifier ({@link SymmetricKeyAlgorithmTags})
	 */
	public override global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag Algorithm {
		get {
			return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)keyData.EncAlgorithm));
		}
	}

	/*
	 * Return the symmetric key algorithm required to decrypt the data protected by this object.
	 *
	 * @param dataDecryptorFactory decryptor factory to use to recover the session data.
	 * @return session key algorithm identifier ({@link SymmetricKeyAlgorithmTags})
	 * @throws PGPException if the session data cannot be recovered.
	 */
	public virtual int GetSymmetricAlgorithm(PbeDataDecryptorFactory dataDecryptorFactory) {
		if (keyData.Version == SymmetricKeyEncSessionPacket.Version4) {
			// SKESK v4 stores cipher algorithm inside the encrypted session data
			byte[] key = dataDecryptorFactory.MakeKeyFromPassPhrase(((int)keyData.EncAlgorithm), keyData.S2k);
			byte[] sessionData = dataDecryptorFactory.RecoverSessionData(((int)keyData.EncAlgorithm), key, keyData.GetSecKeyData());
			return (sbyte)sessionData[0];
		}
		else if (keyData.Version == SymmetricKeyEncSessionPacket.Version5) {
			return ((int)keyData.EncAlgorithm);
		}
		else {
			// SKESK v6 stores the cipher algorithm in the SEIPD v2 packet fields.
			return ((SymmetricEncIntegrityPacket)encData).GetCipherAlgorithm();
		}
	}

	/*
	 * Return the symmetric session key required to decrypt the data protected by this object.
	 *
	 * @param dataDecryptorFactory decryptor factory used to recover the session data.
	 * @return session key
	 * @throws PGPException if the session data cannot be recovered
	 */
	public virtual PgpSessionKey GetSessionKey(PbeDataDecryptorFactory dataDecryptorFactory) {
		byte[] key = dataDecryptorFactory.MakeKeyFromPassPhrase(((int)keyData.EncAlgorithm), keyData.S2k);
		int version = Version;
		if (version == SymmetricKeyEncSessionPacket.Version4) {
			byte[] sessionData = dataDecryptorFactory.RecoverSessionData(((int)keyData.EncAlgorithm), key, keyData.GetSecKeyData());
			int sessionKeyAlg = sessionData[0] & 0xff;
			byte[] sessionKey = Arrays.CopyOfRange(sessionData, 1, sessionData.Length);
			return new PgpSessionKey(sessionKeyAlg, sessionKey);
		}
		else if (version == SymmetricKeyEncSessionPacket.Version5 || version == SymmetricKeyEncSessionPacket.Version6) {
			int sessionKeyAlg = GetSymmetricAlgorithm(dataDecryptorFactory);
			byte[] sessionKey = dataDecryptorFactory.RecoverAEADEncryptedSessionData(keyData, key);
			return new PgpSessionKey(sessionKeyAlg, sessionKey);
		}
		else {
			throw new UnsupportedPacketVersionException("Unsupported packet version: " + version);
		}
	}

	/*
	 * Open an input stream which will provide the decrypted data protected by this object.
	 *
	 * @param dataDecryptorFactory decryptor factory to use to recover the session data and provide
	 *                             the stream.
	 * @return the resulting decrypted input stream, probably containing a sequence of PGP data
	 * objects.
	 * @throws PGPException if the session data cannot be recovered or the stream cannot be created.
	 */
	public virtual InputStream GetDataStream(PbeDataDecryptorFactory dataDecryptorFactory) {
		try {
			PgpSessionKey sessionKey = GetSessionKey(dataDecryptorFactory);
			encStream = CreateDecryptionStream(dataDecryptorFactory, sessionKey);
			return encStream;
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception creating cipher", e);
		}
	}

	/*
	 * @deprecated will be removed in 1.74, use PGPEncryptedDataList.extractSessionKeyEncryptedData() and then apply the dataDecryptorFactory.
	 */
	public virtual InputStream GetDataStream(ISessionKeyDataDecryptorFactory dataDecryptorFactory) {
		try {
			PgpSessionKey sessionKey = dataDecryptorFactory.GetSessionKey();
			encStream = CreateDecryptionStream(dataDecryptorFactory, sessionKey);
			return encStream;
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception creating cipher", e);
		}
	}
}
