namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using ECDsaSigner = Org.BouncyCastle.Crypto.Signers.ECDsaSigner;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using HMacDsaKCalculator = Org.BouncyCastle.Crypto.Signers.HMacDsaKCalculator;
using IDsa = Org.BouncyCastle.Crypto.IDsa;

/// <summary>
/// Implementation class for generation of the raw ECDSA signature type using the BC light-weight API.
/// </summary>
public partial class BcTlsECDsaSigner : BcTlsDssSigner {
	public BcTlsECDsaSigner(BcTlsCrypto crypto, ECPrivateKeyParameters privateKey) : base(crypto, privateKey) {
	}

	protected override IDsa CreateDsaImpl(int cryptoHashAlgorithm) {
		return new ECDsaSigner(new HMacDsaKCalculator(m_crypto.CreateDigest(cryptoHashAlgorithm)));
	}

	protected override short SignatureAlgorithm {
		get {
			return global::Org.BouncyCastle.Tls.SignatureAlgorithm.ecdsa;
		}
	}
}
