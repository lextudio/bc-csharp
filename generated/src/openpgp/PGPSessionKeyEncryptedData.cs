namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;

/// <summary>The basis of PGP encrypted data - encrypted data encrypted using a symmetric session key.</summary>
public partial class PgpSessionKeyEncryptedData : PgpSymmetricKeyEncryptedData {
	private readonly bool passwordDerivedSessionKey;

	internal PgpSessionKeyEncryptedData(InputStreamPacket encData) : this(encData, false) {
	}

	internal PgpSessionKeyEncryptedData(InputStreamPacket encData, bool passwordDerivedSessionKey) : base(encData) {
		this.passwordDerivedSessionKey = passwordDerivedSessionKey;
	}

	public override global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag Algorithm {
		get {
			if (encData is AeadEncDataPacket) {
				AeadEncDataPacket aeadData = (AeadEncDataPacket)encData;
				return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)((sbyte)aeadData.Algorithm);
			}
			else {
				return (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(-1);
				// unknown
			}
		}
	}

	public override int Version {
		get {
			if (encData is AeadEncDataPacket) {
				AeadEncDataPacket aeadData = (AeadEncDataPacket)encData;
				return (sbyte)aeadData.Version;
			}
			else if (encData is SymmetricEncIntegrityPacket) {
				SymmetricEncIntegrityPacket symIntData = (SymmetricEncIntegrityPacket)encData;
				return symIntData.Version;
			}
			else {
				return -1;
				// unmarked
			}
		}
	}

	public virtual InputStream GetDataStream(ISessionKeyDataDecryptorFactory dataDecryptorFactory) {
		encStream = CreateDecryptionStream(dataDecryptorFactory, dataDecryptorFactory.SessionKey);
		return encStream;
	}

	// Only a session key the caller states came from a password may be quick checked - for one recovered from a public key operation the check is the Mister-Zuccherato oracle, and integrity is enforced by the SEIPD v1 MDC.
	protected override bool UseQuickCheck() {
		return passwordDerivedSessionKey;
	}
}
