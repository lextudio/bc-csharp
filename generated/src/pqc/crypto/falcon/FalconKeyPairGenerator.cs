namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class FalconKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private FalconKeyGenerationParameters @params;

	private FalconNist nist;

	private int pk_size;

	private int sk_size;

	public virtual void Init(KeyGenerationParameters param) {
		this.@params = (FalconKeyGenerationParameters)param;
		SecureRandom random = param.Random;
		FalconParameters falconParams = this.@params.Parameters;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("FalconKeyGen", falconParams.GetClassicalSecurityStrength(), falconParams, CryptoServicePurpose.KEYGEN));
		int logn = ((FalconKeyGenerationParameters)param).Parameters.LogN;
		int noncelen = ((FalconKeyGenerationParameters)param).Parameters.NonceLength;
		this.nist = new FalconNist(logn, noncelen, random);
		int n = 1 << logn;
		int sk_coeff_size = 8;
		if (n == 1024) {
			sk_coeff_size = 5;
		}
		else if (n == 256 || n == 512) {
			sk_coeff_size = 6;
		}
		else if (n == 64 || n == 128) {
			sk_coeff_size = 7;
		}
		this.pk_size = 1 + (14 * n / 8);
		this.sk_size = 1 + (2 * sk_coeff_size * n / 8) + (n);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		byte[] pk;
		byte[] sk;
		pk = new byte[pk_size];
		sk = new byte[sk_size];
		byte[][] keyData = nist.CryptoSignKeyPair(pk, sk);
		FalconParameters p = this.@params.Parameters;
		FalconPrivateKeyParameters privk = new FalconPrivateKeyParameters(p, keyData[1], keyData[2], keyData[3], keyData[0]);
		FalconPublicKeyParameters pubk = new FalconPublicKeyParameters(p, keyData[0]);
		return new AsymmetricCipherKeyPair(pubk, privk);
	}
}
