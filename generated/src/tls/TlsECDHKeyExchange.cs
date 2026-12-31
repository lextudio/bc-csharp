namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using TlsCertificateRole = Org.BouncyCastle.Tls.Crypto.TlsCertificateRole;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>(D)TLS ECDH key exchange (see RFC 4492).</summary>
public partial class TlsECDHKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.EcdhEcdsa:
		case KeyExchangeAlgorithm.EcdhRsa:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected ITlsCredentialedAgreement m_agreementCredentials;

	protected ITlsCertificate m_ecdhPeerCertificate;

	public TlsECDHKeyExchange(int keyExchange) : base(CheckKeyExchange(keyExchange)) {
	}

	public override void SkipServerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void ProcessServerCredentials(ITlsCredentials serverCredentials) {
		this.m_agreementCredentials = TlsUtilities.RequireAgreementCredentials(serverCredentials);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		this.m_ecdhPeerCertificate = serverCertificate.GetCertificateAt(0).CheckUsageInRole(TlsCertificateRole.Ecdh);
	}

	public override short[] ClientCertificateTypes {
		get {
			/*
			 * RFC 4492 3. [...] The ECDSA_fixed_ECDH and RSA_fixed_ECDH mechanisms are usable with
			 * ECDH_ECDSA and ECDH_RSA. Their use with ECDHE_ECDSA and ECDHE_RSA is prohibited because
			 * the use of a long-term ECDH client key would jeopardize the forward secrecy property of
			 * these algorithms.
			 */
			return new short[] { ClientCertificateType.ecdsa_fixed_ecdh, ClientCertificateType.rsa_fixed_ecdh };
		}
	}

	public override void SkipClientCredentials() {
		throw new TlsFatalAlert(AlertDescription.unexpected_message);
	}

	public override void ProcessClientCredentials(ITlsCredentials clientCredentials) {
		this.m_agreementCredentials = TlsUtilities.RequireAgreementCredentials(clientCredentials);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		// In this case, the Client Key Exchange message will be sent, but will be empty.
	}

	public override void ProcessClientCertificate(Certificate clientCertificate) {
		this.m_ecdhPeerCertificate = clientCertificate.GetCertificateAt(0).CheckUsageInRole(TlsCertificateRole.Ecdh);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		// For ecdsa_fixed_ecdh and rsa_fixed_ecdh, the key arrived in the client certificate
	}

	public override bool RequiresCertificateVerify {
		get {
			return false;
		}
	}

	public override ITlsSecret GeneratePreMasterSecret() {
		return m_agreementCredentials.GenerateAgreement(m_ecdhPeerCertificate);
	}
}
