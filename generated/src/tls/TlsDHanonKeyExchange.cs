namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsDHConfig = Org.BouncyCastle.Tls.Crypto.TlsDHConfig;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>(D)TLS DH_anon key exchange.</summary>
public partial class TlsDHanonKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.DH_anon:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected ITlsDHGroupVerifier m_dhGroupVerifier;

	protected TlsDHConfig m_dhConfig;

	protected ITlsAgreement m_agreement;

	public TlsDHanonKeyExchange(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier) : this(keyExchange, dhGroupVerifier, null) {
	}

	public TlsDHanonKeyExchange(int keyExchange, TlsDHConfig dhConfig) : this(keyExchange, null, dhConfig) {
	}

	private TlsDHanonKeyExchange(int keyExchange, ITlsDHGroupVerifier dhGroupVerifier, TlsDHConfig dhConfig) : base(CheckKeyExchange(keyExchange)) {
		this.m_dhGroupVerifier = dhGroupVerifier;
		this.m_dhConfig = dhConfig;
	}

	public override void SkipServerCredentials() {
	}

	public override void ProcessServerCredentials(ITlsCredentials serverCredentials) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		throw new TlsFatalAlert(AlertDescription.unexpected_message);
	}

	public override bool RequiresServerKeyExchange {
		get {
			return true;
		}
	}

	public override byte[] GenerateServerKeyExchange() {
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		TlsDHUtilities.WriteDHConfig(m_dhConfig, buf);
		this.m_agreement = m_context.Crypto.CreateDHDomain(m_dhConfig).CreateDH();
		byte[] y = m_agreement.GenerateEphemeral();
		TlsUtilities.WriteOpaque16(y, buf);
		return buf.ToByteArray();
	}

	public override void ProcessServerKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		this.m_dhConfig = TlsDHUtilities.ReceiveDHConfig(m_context, m_dhGroupVerifier, input_);
		byte[] y = TlsUtilities.ReadOpaque16(input_, 1);
		this.m_agreement = m_context.Crypto.CreateDHDomain(m_dhConfig).CreateDH();
		m_agreement.ReceivePeerValue(y);
	}

	public override short[] ClientCertificateTypes {
		get {
			return null;
		}
	}

	public override void ProcessClientCredentials(ITlsCredentials clientCredentials) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] y = m_agreement.GenerateEphemeral();
		TlsUtilities.WriteOpaque16(y, output_);
	}

	public override void ProcessClientCertificate(Certificate clientCertificate) {
		throw new TlsFatalAlert(AlertDescription.unexpected_message);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] y = TlsUtilities.ReadOpaque16(input_, 1);
		m_agreement.ReceivePeerValue(y);
	}

	public override ITlsSecret GeneratePreMasterSecret() {
		return m_agreement.CalculateSecret();
	}
}
