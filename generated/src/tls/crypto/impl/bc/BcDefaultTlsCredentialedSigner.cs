namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using DefaultTlsCredentialedSigner = Org.BouncyCastle.Tls.DefaultTlsCredentialedSigner;
using DsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.DsaPrivateKeyParameters;
using ECPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters;
using Ed25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters;
using Ed448PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters;
using MLDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLDsaPrivateKeyParameters;
using RsaKeyParameters = Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using TlsCryptoParameters = Org.BouncyCastle.Tls.Crypto.TlsCryptoParameters;
using ITlsSigner = Org.BouncyCastle.Tls.Crypto.ITlsSigner;

/// <summary>
/// Credentialed class for generating signatures based on the use of primitives from the BC light-weight API.
/// </summary>
public partial class BcDefaultTlsCredentialedSigner : DefaultTlsCredentialedSigner {
	private static ITlsSigner MakeSigner(BcTlsCrypto crypto, AsymmetricKeyParameter privateKey, global::Org.BouncyCastle.Tls.Certificate certificate, global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm signatureAndHashAlgorithm) {
		if (privateKey is RsaKeyParameters) {
			RsaKeyParameters privKeyRSA = (RsaKeyParameters)privateKey;
			if (signatureAndHashAlgorithm != null) {
				int signatureScheme = SignatureScheme.From(signatureAndHashAlgorithm);
				if (SignatureScheme.IsRsaPss(signatureScheme)) {
					return new BcTlsRsaPssSigner(crypto, privKeyRSA, signatureScheme);
				}
			}
			return new BcTlsRsaSigner(crypto, privKeyRSA);
		}
		else if (privateKey is DsaPrivateKeyParameters) {
			return new BcTlsDsaSigner(crypto, (DsaPrivateKeyParameters)privateKey);
		}
		else if (privateKey is ECPrivateKeyParameters) {
			ECPrivateKeyParameters privKeyEC = (ECPrivateKeyParameters)privateKey;
			if (signatureAndHashAlgorithm != null) {
				int signatureScheme = SignatureScheme.From(signatureAndHashAlgorithm);
				// RFC 8998
				if (SignatureScheme.sm2sig_sm3 == signatureScheme) {
					return new BcTlsSM2Signer(crypto, privKeyEC, signatureScheme);
				}
				if (SignatureScheme.IsECDsa(signatureScheme)) {
					return new BcTlsECDsa13Signer(crypto, privKeyEC, signatureScheme);
				}
			}
			return new BcTlsECDsaSigner(crypto, privKeyEC);
		}
		else if (privateKey is Ed25519PrivateKeyParameters) {
			return new BcTlsEd25519Signer(crypto, (Ed25519PrivateKeyParameters)privateKey);
		}
		else if (privateKey is Ed448PrivateKeyParameters) {
			return new BcTlsEd448Signer(crypto, (Ed448PrivateKeyParameters)privateKey);
		}
		else if (privateKey is MLDsaPrivateKeyParameters) {
			if (signatureAndHashAlgorithm != null) {
				ITlsSigner signer = BcTlsMLDsaSigner.Create(crypto, (MLDsaPrivateKeyParameters)privateKey, SignatureScheme.From(signatureAndHashAlgorithm));
				if (signer != null) {
					return signer;
				}
			}
			throw new System.ArgumentException("ML-DSA private key of wrong type for signature algorithm");
		}
		else if (privateKey is SlhDsaPrivateKeyParameters) {
			if (signatureAndHashAlgorithm != null) {
				ITlsSigner signer = BcTlsSlhDsaSigner.Create(crypto, (SlhDsaPrivateKeyParameters)privateKey, SignatureScheme.From(signatureAndHashAlgorithm));
				if (signer != null) {
					return signer;
				}
			}
			throw new System.ArgumentException("SLH-DSA private key of wrong type for signature algorithm");
		}
		else {
			throw new System.ArgumentException("'privateKey' type not supported: " + privateKey.GetType().GetName());
		}
	}

	public BcDefaultTlsCredentialedSigner(TlsCryptoParameters cryptoParams, BcTlsCrypto crypto, AsymmetricKeyParameter privateKey, global::Org.BouncyCastle.Tls.Certificate certificate, global::Org.BouncyCastle.Tls.SignatureAndHashAlgorithm signatureAndHashAlgorithm) : base(cryptoParams, MakeSigner(crypto, privateKey, certificate, signatureAndHashAlgorithm), certificate, signatureAndHashAlgorithm) {
	}
}
