namespace Org.BouncyCastle.Pqc.Crypto.Bike;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class BikeKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom sr;

	public BikeKemGenerator(SecureRandom random) {
		this.sr = random;
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		BikePublicKeyParameters key = (BikePublicKeyParameters)recipientKey;
		BikeEngine engine = key.Parameters.GetEngine();
		byte[] K = new byte[key.Parameters.LByte];
		byte[] c0 = new byte[key.Parameters.RByte];
		byte[] c1 = new byte[key.Parameters.LByte];
		byte[] h = key.publicKey;
		engine.Encaps(c0, c1, K, h, this.sr);
		byte[] cipherText = Arrays.Concatenate(c0, c1);
		return new SecretWithEncapsulationImpl(Arrays.CopyOfRange(K, 0, key.Parameters.GetSessionKeySize() / 8), cipherText);
	}
}
