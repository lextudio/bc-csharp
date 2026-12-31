namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ECDsaSigner = Org.BouncyCastle.Crypto.Signers.ECDsaSigner;
using ECPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPublicKeyParameters;
using IDsa = Org.BouncyCastle.Crypto.IDsa;

/// <summary>
/// Implementation class for the verification of the raw ECDSA signature type using the BC light-weight API.
/// </summary>
public partial class BcTlsECDsaVerifier : BcTlsDssVerifier {
	public BcTlsECDsaVerifier(BcTlsCrypto crypto, ECPublicKeyParameters publicKey) : base(crypto, publicKey) {
	}

	protected override IDsa CreateDsaImpl() {
		return new ECDsaSigner();
	}

	protected override short SignatureAlgorithm {
		get {
			return global::Org.BouncyCastle.Tls.SignatureAlgorithm.ecdsa;
		}
	}
}
