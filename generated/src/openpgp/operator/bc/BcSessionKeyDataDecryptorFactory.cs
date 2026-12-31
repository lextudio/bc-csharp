namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using IPgpDataDecryptor = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDataDecryptor;
using ISessionKeyDataDecryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.ISessionKeyDataDecryptorFactory;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;

/// <summary>A decryptor factory for handling PGP session keys.</summary>
public partial class BcSessionKeyDataDecryptorFactory : ISessionKeyDataDecryptorFactory {
	private readonly PgpSessionKey sessionKey;

	public BcSessionKeyDataDecryptorFactory(PgpSessionKey sessionKey) {
		this.sessionKey = sessionKey;
	}

	public virtual PgpSessionKey SessionKey {
		get {
			return sessionKey;
		}
	}

	// OpenPGP v4
	public virtual IPgpDataDecryptor CreateDataDecryptor(bool withIntegrityPacket, int encAlgorithm, byte[] key) {
		IBlockCipher engine = BcImplProvider.CreateBlockCipher(encAlgorithm);
		return BcUtil.CreateDataDecryptor(withIntegrityPacket, engine, key);
	}

	// OpenPGP v5
	public virtual IPgpDataDecryptor CreateDataDecryptor(AeadEncDataPacket aeadEncDataPacket, PgpSessionKey sessionKey) {
		return BcAeadUtil.CreateOpenPgpV5DataDecryptor(aeadEncDataPacket, sessionKey);
	}

	// OpenPGP v6
	public virtual IPgpDataDecryptor CreateDataDecryptor(SymmetricEncIntegrityPacket seipd, PgpSessionKey sessionKey) {
		return BcAeadUtil.CreateOpenPgpV6DataDecryptor(seipd, sessionKey);
	}
}
