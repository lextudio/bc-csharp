namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using Ed448Signer = Org.BouncyCastle.Crypto.Signers.Ed448Signer;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;
using TlsUtilities = Org.BouncyCastle.Tls.TlsUtilities;

public partial class BcTlsEd448Signer : BcTlsSigner {
	public BcTlsEd448Signer(BcTlsCrypto crypto, Ed448PrivateKeyParameters privateKey) : base(crypto, privateKey) {
	}

	public override ITlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) {
		if (algorithm == null || SignatureScheme.From(algorithm) != SignatureScheme.ed448) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		Ed448Signer signer = new Ed448Signer(TlsUtilities.EmptyBytes);
		signer.Init(true, m_privateKey);
		return new BcTlsStreamSigner(signer);
	}
}
