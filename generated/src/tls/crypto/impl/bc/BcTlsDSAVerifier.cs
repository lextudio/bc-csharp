namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using DsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPublicKeyParameters;
using DsaSigner = Org.BouncyCastle.Crypto.Signers.DsaSigner;
using IDsa = Org.BouncyCastle.Crypto.IDsa;

/// <summary>
/// Implementation class for the verification of the raw DSA signature type using the BC light-weight API.
/// </summary>
public partial class BcTlsDsaVerifier : BcTlsDssVerifier {
	public BcTlsDsaVerifier(BcTlsCrypto crypto, DsaPublicKeyParameters publicKey) : base(crypto, publicKey) {
	}

	protected override IDsa CreateDsaImpl() {
		return new DsaSigner();
	}

	protected override short SignatureAlgorithm {
		get {
			return global::Org.BouncyCastle.Tls.SignatureAlgorithm.dsa;
		}
	}
}
