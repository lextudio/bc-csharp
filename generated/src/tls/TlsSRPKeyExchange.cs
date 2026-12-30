namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using TeeInputStream = Org.BouncyCastle.Utilities.IO.TeeInputStream;
using TlsCertificate = Org.BouncyCastle.Tls.Crypto.TlsCertificate;
using TlsSecret = Org.BouncyCastle.Tls.Crypto.TlsSecret;
using TlsSrp6Client = Org.BouncyCastle.Tls.Crypto.TlsSrp6Client;
using TlsSrp6Server = Org.BouncyCastle.Tls.Crypto.TlsSrp6Server;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/*
 * (D)TLS SRP key exchange (RFC 5054).
 */
public partial class TlsSrpKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.SRP:
		case KeyExchangeAlgorithm.SRP_DSS:
		case KeyExchangeAlgorithm.SRP_RSA:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected TlsSrpIdentity m_srpIdentity;

	protected TlsSrpConfigVerifier m_srpConfigVerifier;

	protected TlsCertificate m_serverCertificate = null;

	protected byte[] m_srpSalt = null;

	protected TlsSrp6Client m_srpClient = null;

	protected TlsSrpLoginParameters m_srpLoginParameters;

	protected TlsCredentialedSigner m_serverCredentials = null;

	protected TlsSrp6Server m_srpServer = null;

	protected BigInteger m_srpPeerCredentials = null;

	public TlsSrpKeyExchange(int keyExchange, TlsSrpIdentity srpIdentity, TlsSrpConfigVerifier srpConfigVerifier) : base(CheckKeyExchange(keyExchange)) {
		this.m_srpIdentity = srpIdentity;
		this.m_srpConfigVerifier = srpConfigVerifier;
	}

	public TlsSrpKeyExchange(int keyExchange, TlsSrpLoginParameters srpLoginParameters) : base(CheckKeyExchange(keyExchange)) {
		this.m_srpLoginParameters = srpLoginParameters;
	}

	public override void SkipServerCredentials() {
		if (m_keyExchange != KeyExchangeAlgorithm.SRP) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public override void ProcessServerCredentials(TlsCredentials serverCredentials) {
		if (m_keyExchange == KeyExchangeAlgorithm.SRP) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_serverCredentials = TlsUtilities.RequireSignerCredentials(serverCredentials);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		if (m_keyExchange == KeyExchangeAlgorithm.SRP) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_serverCertificate = serverCertificate.GetCertificateAt(0);
	}

	public override bool RequiresServerKeyExchange {
		get {
			return true;
		}
	}

	public override byte[] GenerateServerKeyExchange() {
		TlsSrpConfig config = m_srpLoginParameters.Config;
		this.m_srpServer = m_context.Crypto.CreateSrp6Server(config, m_srpLoginParameters.Verifier);
		BigInteger B = m_srpServer.GenerateServerCredentials();
		BigInteger[] ng = config.GetExplicitNG();
		ServerSrpParams srpParams = new ServerSrpParams(ng[0], ng[1], m_srpLoginParameters.Salt, B);
		DigestInputBuffer digestBuffer = new DigestInputBuffer();
		srpParams.Encode(digestBuffer);
		if (m_serverCredentials != null) {
			TlsUtilities.GenerateServerKeyExchangeSignature(m_context, m_serverCredentials, digestBuffer);
		}
		return digestBuffer.ToByteArray();
	}

	public override void ProcessServerKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		DigestInputBuffer digestBuffer = null;
		InputStream teeIn = input_;
		if (m_keyExchange != KeyExchangeAlgorithm.SRP) {
			digestBuffer = new DigestInputBuffer();
			teeIn = new TeeInputStream(input_, digestBuffer);
		}
		ServerSrpParams srpParams = ServerSrpParams.Parse(teeIn);
		if (digestBuffer != null) {
			TlsUtilities.VerifyServerKeyExchangeSignature(m_context, input_, m_serverCertificate, digestBuffer);
		}
		TlsSrpConfig config = new TlsSrpConfig();
		config.SetExplicitNG(new BigInteger[] { srpParams.GetN(), srpParams.G });
		if (!m_srpConfigVerifier.Accept(config)) {
			throw new TlsFatalAlert(AlertDescription.insufficient_security);
		}
		this.m_srpSalt = srpParams.S;
		/*
		 * RFC 5054 2.5.3: The client MUST abort the handshake with an "illegal_parameter" alert if
		 * B % N = 0.
		 */
		this.m_srpPeerCredentials = ValidatePublicValue(srpParams.GetN(), srpParams.GetB());
		this.m_srpClient = m_context.Crypto.CreateSrp6Client(config);
	}

	public override void ProcessClientCredentials(TlsCredentials clientCredentials) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] identity = m_srpIdentity.GetSrpIdentity();
		byte[] password = m_srpIdentity.GetSrpPassword();
		BigInteger A = m_srpClient.GenerateClientCredentials(m_srpSalt, identity, password);
		TlsSrpUtilities.WriteSrpParameter(A, output_);
		m_context.GetSecurityParametersHandshake().srpIdentity = Arrays.Clone(identity);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		/*
		 * RFC 5054 2.5.4: The server MUST abort the handshake with an "illegal_parameter" alert if
		 * A % N = 0.
		 */
		this.m_srpPeerCredentials = ValidatePublicValue(m_srpLoginParameters.Config.GetExplicitNG()[0], TlsSrpUtilities.ReadSrpParameter(input_));
		m_context.GetSecurityParametersHandshake().srpIdentity = Arrays.Clone(m_srpLoginParameters.Identity);
	}

	public override TlsSecret GeneratePreMasterSecret() {
		BigInteger S = m_srpServer != null ? m_srpServer.CalculateSecret(m_srpPeerCredentials) : m_srpClient.CalculateSecret(m_srpPeerCredentials);
		// TODO Check if this needs to be a fixed size
		return m_context.Crypto.CreateSecret(BigIntegers.AsUnsignedByteArray(S));
	}

	protected static BigInteger ValidatePublicValue(BigInteger N, BigInteger val) {
		val = val.Mod(N);
		// Check that val % N != 0
		if (val.Equals(BigInteger.ZERO)) {
			throw new TlsFatalAlert(AlertDescription.illegal_parameter);
		}
		return val;
	}
}
