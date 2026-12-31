namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TeeInputStream = Org.BouncyCastle.Utilities.IO.TeeInputStream;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

public partial class TlsDheKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.DheDss:
		case KeyExchangeAlgorithm.DheRsa:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected ITlsDHGroupVerifier m_dhGroupVerifier;

	protected TlsDHConfig m_dhConfig;

	protected ITlsCredentialedSigner m_serverCredentials = null;

	protected ITlsCertificate m_serverCertificate = null;

	protected ITlsAgreement m_agreement;

	public TlsDheKeyExchange(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier) : this(keyExchange, dhGroupVerifier, null) {
	}

	public TlsDheKeyExchange(int keyExchange, TlsDHConfig dhConfig) : this(keyExchange, null, dhConfig) {
	}

	private TlsDheKeyExchange(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier, TlsDHConfig dhConfig) : base(CheckKeyExchange(keyExchange)) {
		this.m_dhGroupVerifier = dhGroupVerifier;
		this.m_dhConfig = dhConfig;
	}

	public override void SkipServerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void ProcessServerCredentials(ITlsCredentials serverCredentials) {
		this.m_serverCredentials = TlsUtilities.RequireSignerCredentials(serverCredentials);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		this.m_serverCertificate = serverCertificate.GetCertificateAt(0);
	}

	public override bool RequiresServerKeyExchange {
		get {
			return true;
		}
	}

	public override byte[] GenerateServerKeyExchange() {
		DigestInputBuffer digestBuffer = new DigestInputBuffer();
		TlsDHUtilities.WriteDHConfig(m_dhConfig, digestBuffer);
		this.m_agreement = m_context.Crypto.CreateDHDomain(m_dhConfig).CreateDH();
		byte[] y = m_agreement.GenerateEphemeral();
		TlsUtilities.WriteOpaque16(y, digestBuffer);
		TlsUtilities.GenerateServerKeyExchangeSignature(m_context, m_serverCredentials, digestBuffer);
		return digestBuffer.ToByteArray();
	}

	public override void ProcessServerKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		DigestInputBuffer digestBuffer = new DigestInputBuffer();
		InputStream teeIn = new TeeInputStream(input_, digestBuffer);
		this.m_dhConfig = TlsDHUtilities.ReceiveDHConfig(m_context, m_dhGroupVerifier, teeIn);
		byte[] y = TlsUtilities.ReadOpaque16(teeIn, 1);
		TlsUtilities.VerifyServerKeyExchangeSignature(m_context, input_, m_serverCertificate, digestBuffer);
		this.m_agreement = m_context.Crypto.CreateDHDomain(m_dhConfig).CreateDH();
		m_agreement.ReceivePeerValue(y);
	}

	public override short[] ClientCertificateTypes {
		get {
			return new short[] { ClientCertificateType.dss_sign, ClientCertificateType.ecdsa_sign, ClientCertificateType.rsa_sign };
		}
	}

	public override void ProcessClientCredentials(ITlsCredentials clientCredentials) {
		TlsUtilities.RequireSignerCredentials(clientCredentials);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] y = m_agreement.GenerateEphemeral();
		TlsUtilities.WriteOpaque16(y, output_);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		m_agreement.ReceivePeerValue(TlsUtilities.ReadOpaque16(input_, 1));
	}

	public override ITlsSecret GeneratePreMasterSecret() {
		return m_agreement.CalculateSecret();
	}
}
