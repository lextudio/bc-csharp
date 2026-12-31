namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IPgpDataDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataDecryptor;
using IPgpDigestCalculatorProvider = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculatorProvider;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PbeDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.PbeDataDecryptorFactory;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using SymmetricKeyEncSessionPacket = Org.BouncyCastle.Bcpg.SymmetricKeyEncSessionPacket;
using SymmetricKeyUtilities = Org.BouncyCastle.Bcpg.SymmetricKeyUtilities;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/// <summary>
/// A <see cref="PbeDataDecryptorFactory"/> for handling PBE decryption operations using the Bouncy Castle
/// lightweight API to implement cryptographic primitives.
/// </summary>
public partial class BcPbeDataDecryptorFactory : PbeDataDecryptorFactory {
	/// <summary>Base constructor.</summary>
	/// <param name="pass">the passphrase to use as the primary source of key material.</param>
	/// <param name="calculatorProvider">
	/// a digest calculator provider to provide calculators to support the key generation calculation required.
	/// </param>
	public BcPbeDataDecryptorFactory(char[] pass, IPgpDigestCalculatorProvider calculatorProvider) : base(pass, calculatorProvider, new BcPgps2kCalculator()) {
	}

	/// <summary>Recover the session key from a version 4 SKESK packet used in OpenPGP v4.</summary>
	/// <param name="keyAlgorithm">
	/// the <see cref="ISymmetricKeyAlgorithmTags">encryption algorithm</see> used to
	///                     encrypt the session data.
	/// </param>
	/// <param name="key">the key bytes for the encryption algorithm.</param>
	/// <param name="secKeyData">the encrypted session data to decrypt.</param>
	/// <returns>session key</returns>
	/// <exception cref="PgpException"></exception>
	public override byte[] RecoverSessionData(int keyAlgorithm, byte[] key, byte[] secKeyData) {
		try {
			if (secKeyData != null && secKeyData.Length > 0) {
				IBlockCipher engine = BcImplProvider.CreateBlockCipher(keyAlgorithm);
				return BcUtil.ProcessBufferedBlockCipher(false, engine, key, new byte[engine.GetBlockSize()], secKeyData, 0, secKeyData.Length);
			}
			else {
				byte[] keyBytes = new byte[key.Length + 1];
				keyBytes[0] = (byte)keyAlgorithm;
				JavaSystem.Arraycopy(key, 0, keyBytes, 1, key.Length);
				return keyBytes;
			}
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception recovering session info", e);
		}
	}

	public override byte[] RecoverAEADEncryptedSessionData(SymmetricKeyEncSessionPacket keyData, byte[] ikm) {
		if (keyData.Version < SymmetricKeyEncSessionPacket.Version5) {
			throw new PgpException("SKESK packet MUST be version 5 or later.");
		}
		byte[] hkdfInfo = keyData.GetAAData();
		// Between v5 and v6, these bytes differ
		byte[] kek;
		if (keyData.Version == SymmetricKeyEncSessionPacket.Version5) {
			kek = ikm;
		}
		else if (keyData.Version == SymmetricKeyEncSessionPacket.Version6) {
			// HKDF
			// secretKey := HKDF_sha256(ikm, hkdfInfo).generate()
			int kekLen = SymmetricKeyUtilities.GetKeyLengthInOctets((global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)keyData.EncAlgorithm)));
			kek = BcAeadUtil.GenerateHKDFBytes(ikm, null, hkdfInfo, kekLen);
		}
		else {
			throw new UnsupportedPacketVersionException("Unsupported SKESK packet version encountered: " + keyData.Version);
		}
		// AEAD
		// sessionData := AEAD(secretKey).decrypt(encSessionKey || authTag)
		byte[] data = Arrays.Concatenate(keyData.SecKeyData, keyData.AuthTag);
		return BcAeadUtil.ProcessAEADData(false, ((int)keyData.EncAlgorithm), ((int)keyData.AeadAlgorithm), kek, keyData.GetIV(), keyData.GetAAData(), data, 0, data.Length, BcAeadUtil.RecoverAEADEncryptedSessionDataErrorMessage);
	}

	// OpenPGP v4
	public override IPgpDataDecryptor CreateDataDecryptor(bool withIntegrityPacket, int encAlgorithm, byte[] key) {
		IBlockCipher engine = BcImplProvider.CreateBlockCipher(encAlgorithm);
		return BcUtil.CreateDataDecryptor(withIntegrityPacket, engine, key);
	}

	// OpenPGP v5
	public override IPgpDataDecryptor CreateDataDecryptor(AeadEncDataPacket aeadEncDataPacket, PgpSessionKey sessionKey) {
		return BcAeadUtil.CreateOpenPgpV5DataDecryptor(aeadEncDataPacket, sessionKey);
	}

	// OpenPGP v6
	public override IPgpDataDecryptor CreateDataDecryptor(SymmetricEncIntegrityPacket seipd, PgpSessionKey sessionKey) {
		return BcAeadUtil.CreateOpenPgpV6DataDecryptor(seipd, sessionKey);
	}
}
