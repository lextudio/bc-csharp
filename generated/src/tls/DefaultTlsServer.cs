namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using TlsCrypto = Org.BouncyCastle.Tls.Crypto.TlsCrypto;

public abstract partial class DefaultTlsServer : AbstractTlsServer {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TLS_CHACHA20_POLY1305_SHA256, CipherSuite.TLS_AES_256_GCM_SHA384, CipherSuite.TLS_AES_128_GCM_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384, CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA, CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, CipherSuite.TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256, CipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384, CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA256, CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, CipherSuite.TLS_DHE_RSA_WITH_AES_256_CBC_SHA, CipherSuite.TLS_DHE_RSA_WITH_AES_128_CBC_SHA };

	public DefaultTlsServer(TlsCrypto crypto) : base(crypto) {
	}

	protected virtual TlsCredentialedSigner GetDsaSignerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected virtual TlsCredentialedSigner GetECDsaSignerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected virtual TlsCredentialedDecryptor GetRsaEncryptionCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected virtual TlsCredentialedSigner GetRsaSignerCredentials() {
		throw new TlsFatalAlert(AlertDescription.internal_error);
	}

	protected override int[] GetSupportedCipherSuites() {
		return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
	}

	public override TlsCredentials GetCredentials() {
		SecurityParameters securityParameters = m_context.GetSecurityParametersHandshake();
		switch (securityParameters.KeyExchangeAlgorithm) {
		case KeyExchangeAlgorithm.DHE_DSS:
			return GetDsaSignerCredentials();
		case KeyExchangeAlgorithm.ECDHE_ECDSA:
			return GetECDsaSignerCredentials();
		case KeyExchangeAlgorithm.DHE_RSA:
		case KeyExchangeAlgorithm.ECDHE_RSA:
			return GetRsaSignerCredentials();
		case KeyExchangeAlgorithm.NULL:
			throw new TlsFatalAlert(AlertDescription.internal_error, securityParameters.NegotiatedVersion + " credentials unhandled");
		case KeyExchangeAlgorithm.RSA:
			return GetRsaEncryptionCredentials();
		default:
			/* Note: internal error here; selected a key exchange we don't implement! */
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}
}
