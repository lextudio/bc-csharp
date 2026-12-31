namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

public partial class PgpSymmetricKeyEncryptedData : PgpEncryptedData {
	protected PgpSymmetricKeyEncryptedData(InputStreamPacket encData) : base(encData) {
	}

	protected virtual InputStream CreateDecryptionStream(IPgpDataDecryptorFactory dataDecryptorFactory, PgpSessionKey sessionKey) {
		// OpenPGP v5
		if (encData is AeadEncDataPacket) {
			AeadEncDataPacket aeadData = (AeadEncDataPacket)encData;
			if ((sbyte)aeadData.Algorithm != sessionKey.Algorithm) {
				throw new PgpException("session key and AEAD algorithm mismatch");
			}
			IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(aeadData, sessionKey);
			InputStream encIn = Org.BouncyCastle.Sharpen.InputStream.From(this.InputStream);
			return dataDecryptor.GetInputStream(encIn);
		}
		else if (encData is SymmetricEncIntegrityPacket) {
			SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)encData;
			// OpenPGP v4 (SEIPD v1 with integrity protection)
			if (seipd.Version == SymmetricEncIntegrityPacket.Version1) {
				IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(true, sessionKey.Algorithm, sessionKey.Key);
				return GetDataStream(true, dataDecryptor);
			}
			else if (seipd.Version == SymmetricEncIntegrityPacket.Version2) {
				IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(seipd, sessionKey);
				return dataDecryptor.GetInputStream(Org.BouncyCastle.Sharpen.InputStream.From(this.InputStream));
			}
			else {
				throw new UnsupportedPacketVersionException("Unsupported SEIPD packet version: " + seipd.Version);
			}
		}
		else {
			IPgpDataDecryptor dataDecryptor = dataDecryptorFactory.CreateDataDecryptor(false, sessionKey.Algorithm, sessionKey.Key);
			return GetDataStream(false, dataDecryptor);
		}
	}

	private InputStream GetDataStream(bool withIntegrityPacket, IPgpDataDecryptor dataDecryptor) {
		try {
			InputStream encIn = Org.BouncyCastle.Sharpen.InputStream.From(this.InputStream);
			encIn.Mark(dataDecryptor.BlockSize + 2);
			// iv + 2 octets checksum
			if (ProcessSymmetricEncIntegrityPacketDataStream(withIntegrityPacket, dataDecryptor, encIn, UseQuickCheck())) {
				encIn.Reset();
				throw new PgpDataValidationException("data check failed.");
			}
			return encStream;
		}
		catch (PgpException e) {
			throw e;
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			throw new PgpException("Exception creating cipher", e);
		}
	}

	/// <summary>
	/// Whether the legacy CFB "quick check" on the two repeated prefix bytes of a SEIPD v1 (or SED)
	/// packet is applied when this data is decrypted. Reporting a mismatch is what lets a wrong
	/// passphrase be detected - and the stream rewound to try the next SKESK packet - so the
	/// password-based path keeps it, while a session key recovered from a public key operation
	/// suppresses it: there the report is the Mister-Zuccherato oracle on the CFB prefix and the MDC
	/// is the integrity check. Overridden by <see cref="PgpSessionKeyEncryptedData"/>, where the caller
	/// states which kind of session key it holds.
	/// </summary>
	/// <returns>true if a quick check mismatch should be reported, false if it should be ignored.</returns>
	protected virtual bool UseQuickCheck() {
		return true;
	}
}
