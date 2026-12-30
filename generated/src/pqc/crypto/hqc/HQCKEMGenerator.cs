namespace Org.BouncyCastle.Pqc.Crypto.Hqc;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class HqcKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom random;

	public HqcKemGenerator(SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		HqcPublicKeyParameters key = (HqcPublicKeyParameters)recipientKey;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("HQC", key.Parameters.GetClassicalSecurityStrength(), key, CryptoServicePurpose.ENCRYPTION));
		HqcEngine engine = key.Parameters.GetEngine();
		byte[] K = new byte[key.Parameters.GetSHA512_BYTES()];
		byte[] u = new byte[key.Parameters.GetN_BYTES()];
		byte[] v = new byte[key.Parameters.GetN1N2_BYTES()];
		byte[] salt = new byte[key.Parameters.GetSALT_SIZE_BYTES()];
		byte[] pk = key.PublicKey;
		engine.Encaps(u, v, K, pk, salt, random);
		byte[] cipherText = Arrays.Concatenate(u, v, salt);
		return new SecretWithEncapsulationImpl(Arrays.CopyOfRange(K, 0, 32), cipherText);
	}
}
