namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using DsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPrivateKeyParameters;
using DsaSigner = Org.BouncyCastle.Crypto.Signers.DsaSigner;
using HMacDsaKCalculator = Org.BouncyCastle.Crypto.Signers.HMacDsaKCalculator;
using IDsa = Org.BouncyCastle.Crypto.IDsa;

/// <summary>
/// Implementation class for generation of the raw DSA signature type using the BC light-weight API.
/// </summary>
public partial class BcTlsDsaSigner : BcTlsDssSigner {
	public BcTlsDsaSigner(BcTlsCrypto crypto, DsaPrivateKeyParameters privateKey) : base(crypto, privateKey) {
	}

	protected override IDsa CreateDsaImpl(int cryptoHashAlgorithm) {
		return new DsaSigner(new HMacDsaKCalculator(m_crypto.CreateDigest(cryptoHashAlgorithm)));
	}

	protected override short SignatureAlgorithm {
		get {
			return global::Org.BouncyCastle.Tls.SignatureAlgorithm.dsa;
		}
	}
}
