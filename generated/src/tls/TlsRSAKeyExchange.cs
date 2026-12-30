namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCertificateRole = Org.BouncyCastle.Tls.Crypto.TlsCertificateRole;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using TlsEncryptor = Org.BouncyCastle.Tls.Crypto.TlsEncryptor;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;

/*
 * (D)TLS RSA key exchange.
 */
public partial class TlsRsaKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.RSA:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected TlsCredentialedDecryptor m_serverCredentials = null;

	protected TlsEncryptor m_serverEncryptor;

	protected TlsSecret m_preMasterSecret;

	public TlsRsaKeyExchange(int keyExchange) : base(CheckKeyExchange(keyExchange)) {
	}

	public override void SkipServerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void ProcessServerCredentials(TlsCredentials serverCredentials) {
		this.m_serverCredentials = TlsUtilities.RequireDecryptorCredentials(serverCredentials);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		this.m_serverEncryptor = serverCertificate.GetCertificateAt(0).CreateEncryptor(TlsCertificateRole.RsaEncryption);
	}

	public override short[] GetClientCertificateTypes() {
		return new short[] { ClientCertificateType.rsa_sign, ClientCertificateType.dss_sign, ClientCertificateType.ecdsa_sign };
	}

	public override void ProcessClientCredentials(TlsCredentials clientCredentials) {
		TlsUtilities.RequireSignerCredentials(clientCredentials);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		this.m_preMasterSecret = TlsUtilities.GenerateEncryptedPreMasterSecret(m_context, m_serverEncryptor, output_);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] encryptedPreMasterSecret = TlsUtilities.ReadEncryptedPMS(m_context, input_);
		this.m_preMasterSecret = m_serverCredentials.Decrypt(new TlsCryptoParameters(m_context), encryptedPreMasterSecret);
	}

	public override TlsSecret GeneratePreMasterSecret() {
		TlsSecret tmp = this.m_preMasterSecret;
		this.m_preMasterSecret = null;
		return tmp;
	}
}
