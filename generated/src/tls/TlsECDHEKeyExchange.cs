namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TeeInputStream = Org.BouncyCastle.Utilities.IO.TeeInputStream;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using TlsECConfig = Org.BouncyCastle.Tls.Crypto.TlsECConfig;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;

/// <summary>(D)TLS ECDHE key exchange (see RFC 4492).</summary>
public partial class TlsECDheKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.EcdheEcdsa:
		case KeyExchangeAlgorithm.EcdheRsa:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected TlsECConfig m_ecConfig;

	protected ITlsCredentialedSigner m_serverCredentials = null;

	protected ITlsCertificate m_serverCertificate = null;

	protected ITlsAgreement m_agreement;

	public TlsECDheKeyExchange(int keyExchange) : this(keyExchange, null) {
	}

	public TlsECDheKeyExchange(int keyExchange, TlsECConfig ecConfig) : base(CheckKeyExchange(keyExchange)) {
		this.m_ecConfig = ecConfig;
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
		TlsEccUtilities.WriteECConfig(m_ecConfig, digestBuffer);
		this.m_agreement = m_context.Crypto.CreateECDomain(m_ecConfig).CreateECDH();
		GenerateEphemeral(digestBuffer);
		TlsUtilities.GenerateServerKeyExchangeSignature(m_context, m_serverCredentials, digestBuffer);
		return digestBuffer.ToByteArray();
	}

	public override void ProcessServerKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		DigestInputBuffer digestBuffer = new DigestInputBuffer();
		InputStream teeIn = new TeeInputStream(input_, digestBuffer);
		this.m_ecConfig = TlsEccUtilities.ReceiveECDHConfig(m_context, teeIn);
		byte[] point = TlsUtilities.ReadOpaque8(teeIn, 1);
		TlsUtilities.VerifyServerKeyExchangeSignature(m_context, input_, m_serverCertificate, digestBuffer);
		this.m_agreement = m_context.Crypto.CreateECDomain(m_ecConfig).CreateECDH();
		ProcessEphemeral(point);
	}

	public override short[] ClientCertificateTypes {
		get {
			/*
			 * RFC 4492 3. [...] The ECDSA_fixed_ECDH and RSA_fixed_ECDH mechanisms are usable with
			 * ECDH_ECDSA and ECDH_RSA. Their use with ECDHE_ECDSA and ECDHE_RSA is prohibited because
			 * the use of a long-term ECDH client key would jeopardize the forward secrecy property of
			 * these algorithms.
			 */
			return new short[] { ClientCertificateType.dss_sign, ClientCertificateType.ecdsa_sign, ClientCertificateType.rsa_sign };
		}
	}

	public override void ProcessClientCredentials(ITlsCredentials clientCredentials) {
		TlsUtilities.RequireSignerCredentials(clientCredentials);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		GenerateEphemeral(output_);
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
