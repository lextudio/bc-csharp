namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>(D)TLS ECDH_anon key exchange (see RFC 4492).</summary>
public partial class TlsECDHanonKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.ECDH_anon:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected TlsECConfig m_ecConfig;

	protected ITlsAgreement m_agreement;

	public TlsECDHanonKeyExchange(int keyExchange) : this(keyExchange, null) {
	}

	public TlsECDHanonKeyExchange(int keyExchange, TlsECConfig ecConfig) : base(CheckKeyExchange(keyExchange)) {
		this.m_ecConfig = ecConfig;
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
		TlsEccUtilities.WriteECConfig(m_ecConfig, buf);
		this.m_agreement = m_context.Crypto.CreateECDomain(m_ecConfig).CreateECDH();
		GenerateEphemeral(buf);
		return buf.ToByteArray();
	}

	public override void ProcessServerKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		this.m_ecConfig = TlsEccUtilities.ReceiveECDHConfig(m_context, input_);
		byte[] point = TlsUtilities.ReadOpaque8(input_, 1);
		this.m_agreement = m_context.Crypto.CreateECDomain(m_ecConfig).CreateECDH();
		ProcessEphemeral(point);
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
		GenerateEphemeral(output_);
	}

	public override void ProcessClientCertificate(Certificate clientCertificate) {
		throw new TlsFatalAlert(AlertDescription.unexpected_message);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] point = TlsUtilities.ReadOpaque8(input_, 1);
		ProcessEphemeral(point);
	}

	public override ITlsSecret GeneratePreMasterSecret() {
		return m_agreement.CalculateSecret();
	}

	protected virtual void GenerateEphemeral(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] point = m_agreement.GenerateEphemeral();
		TlsUtilities.WriteOpaque8(point, output_);
	}

	protected virtual void ProcessEphemeral(byte[] point) {
		TlsEccUtilities.CheckPointEncoding(m_ecConfig.NamedGroup, point);
		this.m_agreement.ReceivePeerValue(point);
	}
}
