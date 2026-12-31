namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

public abstract partial class DefaultTlsServer : AbstractTlsServer {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TlsChacha20Poly1305Sha256, CipherSuite.TlsAes256GcmSha384, CipherSuite.TlsAes128GcmSha256, CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256, CipherSuite.TlsEcdheRsaWithAes256GcmSha384, CipherSuite.TlsEcdheRsaWithAes128GcmSha256, CipherSuite.TlsEcdheRsaWithAes256CbcSha384, CipherSuite.TlsEcdheRsaWithAes128CbcSha256, CipherSuite.TlsEcdheRsaWithAes256CbcSha, CipherSuite.TlsEcdheRsaWithAes128CbcSha, CipherSuite.TlsDheRsaWithChacha20Poly1305Sha256, CipherSuite.TlsDheRsaWithAes256GcmSha384, CipherSuite.TlsDheRsaWithAes128GcmSha256, CipherSuite.TlsDheRsaWithAes256CbcSha256, CipherSuite.TlsDheRsaWithAes128CbcSha256, CipherSuite.TlsDheRsaWithAes256CbcSha, CipherSuite.TlsDheRsaWithAes128CbcSha };

	public DefaultTlsServer(ITlsCrypto crypto) : base(crypto) {
	}

	protected virtual ITlsCredentialedSigner DsaSignerCredentials {
		get {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected virtual ITlsCredentialedSigner ECDsaSignerCredentials {
		get {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected virtual ITlsCredentialedDecryptor RsaEncryptionCredentials {
		get {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected virtual ITlsCredentialedSigner RsaSignerCredentials {
		get {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected override int[] SupportedCipherSuites {
		get {
			return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
		}
	}

	public override ITlsCredentials Credentials {
		get {
			SecurityParameters securityParameters = m_context.SecurityParametersHandshake;
			switch (securityParameters.KeyExchangeAlgorithm) {
			case KeyExchangeAlgorithm.DheDss:
				return DsaSignerCredentials;
			case KeyExchangeAlgorithm.EcdheEcdsa:
				return ECDsaSignerCredentials;
			case KeyExchangeAlgorithm.DheRsa:
			case KeyExchangeAlgorithm.EcdheRsa:
				return RsaSignerCredentials;
			case KeyExchangeAlgorithm.Null:
				throw new TlsFatalAlert(AlertDescription.internal_error, securityParameters.NegotiatedVersion + " credentials unhandled");
			case KeyExchangeAlgorithm.Rsa:
				return RsaEncryptionCredentials;
			default:
				/* Note: internal error here; selected a key exchange we don't implement! */
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
		}
	}
}
