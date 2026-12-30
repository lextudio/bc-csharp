namespace Org.BouncyCastle.Crypto.Kems;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using MLKemEngine = Org.BouncyCastle.Crypto.Kems.MLKem.MLKemEngine;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class MLKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom random;

	public MLKemGenerator(SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		MLKemPublicKeyParameters key = (MLKemPublicKeyParameters)recipientKey;
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties("ML-KEM", key.Parameters.GetClassicalSecurityStrength(), key, CryptoServicePurpose.ENCRYPTION));
		byte[] randBytes = new byte[MLKemEngine.SymBytes];
		random.NextBytes(randBytes);
		ISecretWithEncapsulation secretWithEncapsulation = InternalGenerateEncapsulated(key, randBytes);
		// randBytes is the message: with the public key it gives the shared secret
		Arrays.Clear(randBytes);
		return secretWithEncapsulation;
	}

	/* @deprecated Use {@link #internalGenerateEncapsulated(MLKEMPublicKeyParameters, byte[])} instead. */
	public virtual ISecretWithEncapsulation InternalGenerateEncapsulated(AsymmetricKeyParameter recipientKey, byte[] randBytes) {
		return InternalGenerateEncapsulated((MLKemPublicKeyParameters)recipientKey, randBytes);
	}

	public static ISecretWithEncapsulation InternalGenerateEncapsulated(MLKemPublicKeyParameters recipientKey, byte[] randBytes) {
		if (randBytes.Length != MLKemEngine.SymBytes) {
			throw new System.ArgumentException("'randBytes' has invalid length");
		}
		MLKemEngine engine = MLKemEngine.GetInstance(recipientKey.Parameters);
		byte[][] kemEncrypt = engine.KemEncrypt(recipientKey, randBytes);
		return new global::Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl(kemEncrypt[0], kemEncrypt[1]);
	}
}
