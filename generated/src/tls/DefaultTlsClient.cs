namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using ITlsCrypto = Org.BouncyCastle.Tls.Crypto.ITlsCrypto;

public abstract partial class DefaultTlsClient : AbstractTlsClient {
	private static readonly int[] DEFAULT_CIPHER_SUITES = new int[] { CipherSuite.TlsChacha20Poly1305Sha256, CipherSuite.TlsAes128GcmSha256, CipherSuite.TlsEcdheEcdsaWithChacha20Poly1305Sha256, CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256, CipherSuite.TlsEcdheEcdsaWithAes128CbcSha256, CipherSuite.TlsEcdheEcdsaWithAes128CbcSha, CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256, CipherSuite.TlsEcdheRsaWithAes128GcmSha256, CipherSuite.TlsEcdheRsaWithAes128CbcSha256, CipherSuite.TlsEcdheRsaWithAes128CbcSha, CipherSuite.TlsDheRsaWithChacha20Poly1305Sha256, CipherSuite.TlsDheRsaWithAes128GcmSha256, CipherSuite.TlsDheRsaWithAes128CbcSha256, CipherSuite.TlsDheRsaWithAes128CbcSha };

	public DefaultTlsClient(ITlsCrypto crypto) : base(crypto) {
	}

	protected override int[] SupportedCipherSuites {
		get {
			return TlsUtilities.GetSupportedCipherSuites(Crypto, DEFAULT_CIPHER_SUITES);
		}
	}
}
