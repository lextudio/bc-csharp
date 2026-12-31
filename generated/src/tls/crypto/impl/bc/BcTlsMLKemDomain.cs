namespace Org.BouncyCastle.Tls.Crypto.Impl.BC;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using MLKemExtractor = Org.BouncyCastle.Crypto.Kems.MLKemExtractor;
using MLKemGenerator = Org.BouncyCastle.Crypto.Kems.MLKemGenerator;
using MLKemKeyGenerationParameters = Org.BouncyCastle.Crypto.Parameters.MLKemKeyGenerationParameters;
using MLKemKeyPairGenerator = Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator;
using MLKemParameters = Org.BouncyCastle.Crypto.Parameters.MLKemParameters;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using NamedGroup = Org.BouncyCastle.Tls.NamedGroup;
using ITlsAgreement = Org.BouncyCastle.Tls.Crypto.ITlsAgreement;
using TlsKemConfig = Org.BouncyCastle.Tls.Crypto.TlsKemConfig;
using ITlsKemDomain = Org.BouncyCastle.Tls.Crypto.ITlsKemDomain;

public partial class BcTlsMLKemDomain : ITlsKemDomain {
	public static MLKemParameters GetDomainParameters(TlsKemConfig kemConfig) {
		switch (kemConfig.NamedGroup) {
		case NamedGroup.OQS_mlkem512:
		case NamedGroup.Mlkem512:
			return MLKemParameters.ml_kem_512;
		case NamedGroup.OQS_mlkem768:
		case NamedGroup.Mlkem768:
			return MLKemParameters.ml_kem_768;
		case NamedGroup.OQS_mlkem1024:
		case NamedGroup.Mlkem1024:
			return MLKemParameters.ml_kem_1024;
		default:
			throw new System.ArgumentException("No ML-KEM configuration provided");
		}
	}

	protected readonly BcTlsCrypto m_crypto;

	protected readonly MLKemParameters m_domainParameters;

	protected readonly bool m_isServer;

	public BcTlsMLKemDomain(BcTlsCrypto crypto, TlsKemConfig kemConfig) {
		this.m_crypto = crypto;
		this.m_domainParameters = GetDomainParameters(kemConfig);
		this.m_isServer = kemConfig.IsServer;
	}

	public virtual BcTlsSecret AdoptLocalSecret(byte[] secret) {
		return m_crypto.AdoptLocalSecret(secret);
	}

	public virtual ITlsAgreement CreateKem() {
		return new BcTlsMLKem(this);
	}

	public virtual BcTlsSecret Decapsulate(MLKemPrivateKeyParameters privateKey, byte[] ciphertext) {
		MLKemExtractor kemExtract = new MLKemExtractor(privateKey);
		byte[] secret = kemExtract.ExtractSecret(ciphertext);
		return AdoptLocalSecret(secret);
	}

	public virtual MLKemPublicKeyParameters DecodePublicKey(byte[] encoding) {
		return new MLKemPublicKeyParameters(m_domainParameters, encoding);
	}

	public virtual ISecretWithEncapsulation Encapsulate(MLKemPublicKeyParameters publicKey) {
		MLKemGenerator kemGen = new MLKemGenerator(m_crypto.SecureRandom);
		return kemGen.GenerateEncapsulated(publicKey);
	}

	public virtual byte[] EncodePublicKey(MLKemPublicKeyParameters publicKey) {
		return publicKey.GetEncoded();
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		MLKemKeyPairGenerator keyPairGenerator = new MLKemKeyPairGenerator();
		keyPairGenerator.Init(new MLKemKeyGenerationParameters(m_crypto.SecureRandom, m_domainParameters));
		return keyPairGenerator.GenerateKeyPair();
	}

	public virtual bool IsServer {
		get {
			return m_isServer;
		}
	}
}
