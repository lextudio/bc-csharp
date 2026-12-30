namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class NtruPlusKemGenerator : IEncapsulatedSecretGenerator {
	private readonly SecureRandom sr;

	public NtruPlusKemGenerator(SecureRandom random) {
		this.sr = CryptoServicesRegistrar.GetSecureRandom(random);
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		NtruPlusPublicKeyParameters key = (NtruPlusPublicKeyParameters)recipientKey;
		NtruPlusParameters @params = key.GetParameters();
		byte[] ct = new byte[@params.GetCiphertextBytes()];
		byte[] ss = new byte[NtruPlusEngine.SSBytes];
		NtruPlusEngine engine = new NtruPlusEngine(@params);
		byte[] coins = new byte[@params.GetN() >> 3];
		sr.NextBytes(coins);
		if (engine.Crypto_kem_enc_derand(ct, 0, ss, 0, key.GetEncoded(), 0, coins, 0) != 0) {
			throw new System.ArgumentException("invalid public key");
		}
		return new SecretWithEncapsulationImpl(ss, ct);
	}
}
