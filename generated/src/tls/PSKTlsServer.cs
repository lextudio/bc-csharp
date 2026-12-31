namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

public partial class PskTlsServer : AbstractTlsServer {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TlsEcdhePskWithChacha20Poly1305Sha256, CipherSuite.TlsEcdhePskWithAes256CbcSha384, CipherSuite.TlsEcdhePskWithAes128CbcSha256, CipherSuite.TlsEcdhePskWithAes256CbcSha, CipherSuite.TlsEcdhePskWithAes128CbcSha, CipherSuite.TlsDhePskWithChacha20Poly1305Sha256, CipherSuite.TlsDhePskWithAes256GcmSha384, CipherSuite.TlsDhePskWithAes128GcmSha256, CipherSuite.TlsDhePskWithAes256CbcSha384, CipherSuite.TlsDhePskWithAes128CbcSha256, CipherSuite.TlsDhePskWithAes256CbcSha, CipherSuite.TlsDhePskWithAes128CbcSha };

	protected ITlsPskIdentityManager m_pskIdentityManager;

	public PskTlsServer(ITlsCrypto crypto, ITlsPskIdentityManager pskIdentityManager) : base(crypto) {
		this.m_pskIdentityManager = pskIdentityManager;
	}

	protected virtual ITlsCredentialedDecryptor RsaEncryptionCredentials {
		get {
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}

	protected override ProtocolVersion[] GetSupportedVersions() {
		return ProtocolVersion.TLSv12.Only();
	}

	protected override int[] SupportedCipherSuites {
		get {
			return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
		}
	}

	public override ITlsCredentials Credentials {
		get {
			int keyExchangeAlgorithm = m_context.SecurityParametersHandshake.KeyExchangeAlgorithm;
			switch (keyExchangeAlgorithm) {
			case KeyExchangeAlgorithm.DhePsk:
			case KeyExchangeAlgorithm.EcdhePsk:
			case KeyExchangeAlgorithm.Psk:
				return null;
			case KeyExchangeAlgorithm.RsaPsk:
				return RsaEncryptionCredentials;
			default:
				/* Note: internal error here; selected a key exchange we don't implement! */
				throw new TlsFatalAlert(AlertDescription.internal_error);
			}
		}
	}

	public override ITlsPskIdentityManager PskIdentityManager {
		get {
			return m_pskIdentityManager;
		}
	}
}
