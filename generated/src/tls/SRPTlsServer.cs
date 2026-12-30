namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

public partial class SrpTlsServer : AbstractTlsServer {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA, CipherSuite.TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA, CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA, CipherSuite.TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA, CipherSuite.TLS_SRP_SHA_WITH_AES_256_CBC_SHA, CipherSuite.TLS_SRP_SHA_WITH_AES_128_CBC_SHA };

	protected TlsSrpIdentityManager m_srpIdentityManager;

	protected byte[] m_srpIdentity = null;

	protected TlsSrpLoginParameters m_srpLoginParameters = null;

	public SrpTlsServer(TlsCrypto crypto, TlsSrpIdentityManager srpIdentityManager) : base(crypto) {
		this.m_srpIdentityManager = srpIdentityManager;
	}

	protected virtual TlsCredentialedSigner GetDsaSignerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected virtual TlsCredentialedSigner GetRsaSignerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected override ProtocolVersion[] GetSupportedVersions() {
		return ProtocolVersion.TLSv12.Only();
	}

	protected override int[] GetSupportedCipherSuites() {
		return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
	}

	public override void ProcessClientExtensions(System.Collections.Generic.IDictionary<System.Int32,System.Byte[]> clientExtensions) {
		Hashtable<object, object> clientExtensions_ = Org.BouncyCastle.Sharpen.NetCollections.From(clientExtensions, (Hashtable<object, object>)null);
		base.ProcessClientExtensions(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
		this.m_srpIdentity = TlsSrpUtilities.GetSrpExtension(Org.BouncyCastle.Sharpen.NetCollections.ToDictionary<System.Int32,System.Byte[]>(clientExtensions_));
	}

	public override int GetSelectedCipherSuite() {
		int cipherSuite = base.GetSelectedCipherSuite();
		if (TlsSrpUtilities.IsSrpCipherSuite(cipherSuite)) {
			if (m_srpIdentity != null) {
				this.m_srpLoginParameters = m_srpIdentityManager.GetLoginParameters(m_srpIdentity);
			}
			if (m_srpLoginParameters == null) {
				throw new TlsFatalAlert(AlertDescription.unknown_psk_identity);
			}
		}
		return cipherSuite;
	}

	public override TlsCredentials GetCredentials() {
		int keyExchangeAlgorithm = m_context.GetSecurityParametersHandshake().KeyExchangeAlgorithm;
		switch (keyExchangeAlgorithm) {
		case KeyExchangeAlgorithm.SRP:
			return null;
		case KeyExchangeAlgorithm.SRP_DSS:
			return GetDsaSignerCredentials();
		case KeyExchangeAlgorithm.SRP_RSA:
			return GetRsaSignerCredentials();
		default:
			/* Note: internal error here; selected a key exchange we don't implement! */
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	public override TlsSrpLoginParameters GetSrpLoginParameters() {
		return m_srpLoginParameters;
	}
}
