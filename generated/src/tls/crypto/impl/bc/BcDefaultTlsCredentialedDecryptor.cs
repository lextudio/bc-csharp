namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ProtocolVersion = Org.BouncyCastle.Tls.ProtocolVersion;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using ITlsCredentialedDecryptor = Org.BouncyCastle.Tls.ITlsCredentialedDecryptor;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsRsaKeyExchange = Org.BouncyCastle.Crypto.Tls.TlsRsaKeyExchange;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>
/// Credentialed class decrypting RSA encrypted secrets sent from a peer for our end of the TLS connection using the BC light-weight API.
/// </summary>
public partial class BcDefaultTlsCredentialedDecryptor : ITlsCredentialedDecryptor {
	protected BcTlsCrypto m_crypto;

	protected global::Org.BouncyCastle.Tls.Certificate m_certificate;

	protected AsymmetricKeyParameter m_privateKey;

	public BcDefaultTlsCredentialedDecryptor(BcTlsCrypto crypto, global::Org.BouncyCastle.Tls.Certificate certificate, AsymmetricKeyParameter privateKey) {
		if (crypto == null) {
			throw new System.ArgumentException("'crypto' cannot be null");
		}
		if (certificate == null) {
			throw new System.ArgumentException("'certificate' cannot be null");
		}
		if (certificate.IsEmpty) {
			throw new System.ArgumentException("'certificate' cannot be empty");
		}
		if (privateKey == null) {
			throw new System.ArgumentException("'privateKey' cannot be null");
		}
		if (!privateKey.IsPrivate) {
			throw new System.ArgumentException("'privateKey' must be private");
		}
		if (privateKey is RsaKeyParameters) {
		}
		else {
			throw new System.ArgumentException("'privateKey' type not supported: " + privateKey.GetType().GetName());
		}
		this.m_crypto = crypto;
		this.m_certificate = certificate;
		this.m_privateKey = privateKey;
	}

	public virtual global::Org.BouncyCastle.Tls.Certificate Certificate {
		get {
			return m_certificate;
		}
	}

	public virtual ITlsSecret Decrypt(TlsCryptoParameters cryptoParams, byte[] ciphertext) {
		// TODO Keep only the decryption itself here - move error handling outside
		return SafeDecryptPreMasterSecret(cryptoParams, (RsaKeyParameters)m_privateKey, ciphertext);
	}

	/*
	 * TODO[tls-ops] Probably need to make RSA encryption/decryption into TlsCrypto functions so that users
	 * can implement "generic" encryption credentials externally
	 */
	protected virtual ITlsSecret SafeDecryptPreMasterSecret(TlsCryptoParameters cryptoParams, RsaKeyParameters rsaServerPrivateKey, byte[] encryptedPreMasterSecret) {
		ProtocolVersion expectedVersion = cryptoParams.RsaPreMasterSecretVersion;
		byte[] preMasterSecret = TlsRsaKeyExchange.DecryptPreMasterSecret(encryptedPreMasterSecret, 0, encryptedPreMasterSecret.Length, rsaServerPrivateKey, expectedVersion.FullVersion, m_crypto.SecureRandom);
		return m_crypto.CreateSecret(preMasterSecret);
	}
}
