namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using TeeInputStream = Org.BouncyCastle.Utilities.IO.TeeInputStream;
using ITlsCertificate = Org.BouncyCastle.Tls.Crypto.ITlsCertificate;
using ITlsSecret = Org.BouncyCastle.Tls.Crypto.ITlsSecret;
using ITlsSrp6Client = Org.BouncyCastle.Tls.Crypto.ITlsSrp6Client;
using ITlsSrp6Server = Org.BouncyCastle.Tls.Crypto.ITlsSrp6Server;
using TlsSrpConfig = Org.BouncyCastle.Tls.Crypto.TlsSrpConfig;

/// <summary>(D)TLS SRP key exchange (RFC 5054).</summary>
public partial class TlsSrpKeyExchange : AbstractTlsKeyExchange {
	private static int CheckKeyExchange(int keyExchange) {
		switch (keyExchange) {
		case KeyExchangeAlgorithm.Srp:
		case KeyExchangeAlgorithm.SrpDss:
		case KeyExchangeAlgorithm.SrpRsa:
			return keyExchange;
		default:
			throw new System.ArgumentException("unsupported key exchange algorithm");
		}
	}

	protected ITlsSrpIdentity m_srpIdentity;

	protected ITlsSrpConfigVerifier m_srpConfigVerifier;

	protected ITlsCertificate m_serverCertificate = null;

	protected byte[] m_srpSalt = null;

	protected ITlsSrp6Client m_srpClient = null;

	protected TlsSrpLoginParameters m_srpLoginParameters;

	protected ITlsCredentialedSigner m_serverCredentials = null;

	protected ITlsSrp6Server m_srpServer = null;

	protected BigInteger m_srpPeerCredentials = null;

	public TlsSrpKeyExchange(int keyExchange, ITlsSrpIdentity srpIdentity, ITlsSrpConfigVerifier srpConfigVerifier) : base(CheckKeyExchange(keyExchange)) {
		this.m_srpIdentity = srpIdentity;
		this.m_srpConfigVerifier = srpConfigVerifier;
	}

	public TlsSrpKeyExchange(int keyExchange, TlsSrpLoginParameters srpLoginParameters) : base(CheckKeyExchange(keyExchange)) {
		this.m_srpLoginParameters = srpLoginParameters;
	}

	public override void SkipServerCredentials() {
		if (m_keyExchange != KeyExchangeAlgorithm.Srp) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public override void ProcessServerCredentials(ITlsCredentials serverCredentials) {
		if (m_keyExchange == KeyExchangeAlgorithm.Srp) {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
		this.m_serverCredentials = TlsUtilities.RequireSignerCredentials(serverCredentials);
	}

	public override void ProcessServerCertificate(Certificate serverCertificate) {
		if (m_keyExchange == KeyExchangeAlgorithm.Srp) {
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
		BigInteger[] ng = config.ExplicitNG;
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
		if (m_keyExchange != KeyExchangeAlgorithm.Srp) {
			digestBuffer = new DigestInputBuffer();
			teeIn = new TeeInputStream(input_, digestBuffer);
		}
		ServerSrpParams srpParams = ServerSrpParams.Parse(teeIn);
		if (digestBuffer != null) {
			TlsUtilities.VerifyServerKeyExchangeSignature(m_context, input_, m_serverCertificate, digestBuffer);
		}
		TlsSrpConfig config = new TlsSrpConfig();
		config.ExplicitNG = new BigInteger[] { srpParams.GetN(), srpParams.G };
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

	public override void ProcessClientCredentials(ITlsCredentials clientCredentials) {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	public override void GenerateClientKeyExchange(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		byte[] identity = m_srpIdentity.SrpIdentity;
		byte[] password = m_srpIdentity.SrpPassword;
		BigInteger A = m_srpClient.GenerateClientCredentials(m_srpSalt, identity, password);
		TlsSrpUtilities.WriteSrpParameter(A, output_);
		m_context.SecurityParametersHandshake.srpIdentity = Arrays.Clone(identity);
	}

	public override void ProcessClientKeyExchange(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		/*
		 * RFC 5054 2.5.4: The server MUST abort the handshake with an "illegal_parameter" alert if
		 * A % N = 0.
		 */
		this.m_srpPeerCredentials = ValidatePublicValue(m_srpLoginParameters.Config.ExplicitNG[0], TlsSrpUtilities.ReadSrpParameter(input_));
		m_context.SecurityParametersHandshake.srpIdentity = Arrays.Clone(m_srpLoginParameters.Identity);
	}

	public override ITlsSecret GeneratePreMasterSecret() {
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
