namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

public partial class PskTlsClient : AbstractTlsClient {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TlsEcdhePskWithChacha20Poly1305Sha256, CipherSuite.TlsEcdhePskWithAes128CbcSha256, CipherSuite.TlsEcdhePskWithAes128CbcSha, CipherSuite.TlsDhePskWithChacha20Poly1305Sha256, CipherSuite.TlsDhePskWithAes128GcmSha256, CipherSuite.TlsDhePskWithAes128CbcSha256, CipherSuite.TlsDhePskWithAes128CbcSha };

	protected ITlsPskIdentity m_pskIdentity;

	public PskTlsClient(ITlsCrypto crypto, byte[] identity, byte[] psk) : this(crypto, new BasicTlsPskIdentity(identity, psk)) {
	}

	public PskTlsClient(ITlsCrypto crypto, ITlsPskIdentity pskIdentity) : base(crypto) {
		this.m_pskIdentity = pskIdentity;
	}

	protected override ProtocolVersion[] GetSupportedVersions() {
		return ProtocolVersion.TLSv12.Only();
	}

	protected override int[] SupportedCipherSuites {
		get {
			return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
		}
	}

	public override ITlsPskIdentity PskIdentity {
		get {
			return m_pskIdentity;
		}
	}

	public override ITlsAuthentication Authentication {
		get {
			/*
			 * Note: This method is not called unless a server certificate is sent, which may be the
			 * case e.g. for RSA_PSK key exchange.
			 */
			throw new TlsFatalAlert(AlertDescription.internal_error);
		}
	}
}
