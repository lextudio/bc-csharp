namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using TlsCertificateRole = Org.BouncyCastle.Tls.Crypto.TlsCertificateRole;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>(D)TLS DH key exchange.</summary>
public partial class TlsDHKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.DhDss:
		case KeyExchangeAlgorithm.DhRsa:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected ITlsCredentialedAgreement m_agreementCredentials;

	protected ITlsCertificate m_dhPeerCertificate;

	public TlsDHKeyExchange(int keyExchange) : base(CheckKeyExchange(keyExchange)) {
	}

	public override void SkipServerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void ProcessServerCredentials(ITlsCredentials serverCredentials) {
		this.m_agreementCredentials = TlsUtilities.RequireAgreementCredentials(serverCredentials);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		this.m_dhPeerCertificate = serverCertificate.GetCertificateAt(0).CheckUsageInRole(TlsCertificateRole.Dh);
	}

	public override short[] ClientCertificateTypes {
		get {
			return new short[] { ClientCertificateType.dss_fixed_dh, ClientCertificateType.rsa_fixed_dh };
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
		/*
		 * RFC 2246 7.4.7.2 If the client certificate already contains a suitable Diffie-Hellman
		 * key, then Yc is implicit and does not need to be sent again. In this case, the Client Key
		 * Exchange message will be sent, but will be empty.
		 */
	}

	public override void ProcessClientCertificate(Certificate clientCertificate) {
		this.m_dhPeerCertificate = clientCertificate.GetCertificateAt(0).CheckUsageInRole(TlsCertificateRole.Dh);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		// For dss_fixed_dh and rsa_fixed_dh, the key arrived in the client certificate
	}

	public override bool RequiresCertificateVerify {
		get {
			return false;
		}
	}

	public override ITlsSecret GeneratePreMasterSecret() {
		return m_agreementCredentials.GenerateAgreement(m_dhPeerCertificate);
	}
}
