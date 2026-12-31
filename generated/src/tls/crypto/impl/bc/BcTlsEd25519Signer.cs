namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed25519Signer = Org.BouncyCastle.Crypto.Signers.Ed25519Signer;
using SignatureAndHashAlgorithm = Org.BouncyCastle.Tls.SignatureAndHashAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using ITlsStreamSigner = Org.BouncyCastle.Tls.Crypto.ITlsStreamSigner;

public partial class BcTlsEd25519Signer : BcTlsSigner {
	public BcTlsEd25519Signer(BcTlsCrypto crypto, Ed25519PrivateKeyParameters privateKey) : base(crypto, privateKey) {
	}

	public override ITlsStreamSigner GetStreamSigner(SignatureAndHashAlgorithm algorithm) {
		if (algorithm == null || SignatureScheme.From(algorithm) != SignatureScheme.ed25519) {
			throw new System.InvalidOperationException("Invalid algorithm: " + algorithm);
		}
		Ed25519Signer signer = new Ed25519Signer();
		signer.Init(true, m_privateKey);
		return new BcTlsStreamSigner(signer);
	}
}
