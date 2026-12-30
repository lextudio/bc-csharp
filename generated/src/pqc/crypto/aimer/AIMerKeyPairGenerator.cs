namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Implementation of the AIMer asymmetric key pair generator following the AIMer signature scheme specifications.
 * <p>
 * This generator produces {@link AIMerPublicKeyParameters} and {@link AIMerPrivateKeyParameters} based on the
 * AIMer algorithm parameters. The implementation follows the specification defined in the official AIMer
 * documentation and reference implementation.
 * </p>
 *
 * <p>AIMer is a <b>selected algorithm</b> in the <b>Korean Post-Quantum Cryptography (KPQC) project</b>.
 *
 * <p>References:</p>
 * <ul>
 *   <li><a href="https://aimer-signature.org/">AIMer Official Website</a></li>
 *   <li><a href="https://aimer-signature.org/docs/AIMer_Specification_v260130.pdf">AIMer Specification Document</a></li>
 *   <li><a href="https://github.com/samsungsds-research-papers/AIMer">AIMer Reference Implementation (unavailable right now)</a></li>
 * </ul>
 */
public partial class AIMerKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private AIMerKeyGenerationParameters aimerKeyGenerationParameters;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters @params) {
		this.aimerKeyGenerationParameters = (AIMerKeyGenerationParameters)@params;
		this.random = @params.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		byte[] pk = new byte[aimerKeyGenerationParameters.GetParameters().GetPublicKeyBytes()];
		byte[] sk = new byte[aimerKeyGenerationParameters.GetParameters().GetSecretKeyBytes()];
		int AIM2_IV_SIZE = aimerKeyGenerationParameters.GetParameters().GetAim2IVSize();
		int AIM2_NUM_BYTES_FIELD = aimerKeyGenerationParameters.GetParameters().GetAim2NumBytesField();
		AIMerEngine engine = new AIMerEngine(aimerKeyGenerationParameters.GetParameters());
		byte[] tmp = new byte[AIM2_NUM_BYTES_FIELD];
		byte[] iv = new byte[AIM2_IV_SIZE];
		random.NextBytes(tmp);
		// Fill entire sk array with random bytes
		random.NextBytes(iv);
		// Fill entire pk array with random bytes
		JavaSystem.Arraycopy(tmp, 0, sk, 0, AIM2_IV_SIZE);
		JavaSystem.Arraycopy(iv, 0, pk, 0, AIM2_IV_SIZE);
		byte[] ciphertext = new byte[AIM2_NUM_BYTES_FIELD];
		engine.Aim2(ciphertext, sk, iv);
		// Copy ciphertext to pk after IV
		JavaSystem.Arraycopy(ciphertext, 0, pk, AIM2_IV_SIZE, AIM2_NUM_BYTES_FIELD);
		JavaSystem.Arraycopy(pk, 0, sk, AIM2_NUM_BYTES_FIELD, AIM2_IV_SIZE + AIM2_NUM_BYTES_FIELD);
		// form keys
		AIMerPublicKeyParameters publicKey = new AIMerPublicKeyParameters(aimerKeyGenerationParameters.GetParameters(), pk);
		AIMerPrivateKeyParameters privateKey = new AIMerPrivateKeyParameters(aimerKeyGenerationParameters.GetParameters(), sk);
		return new AsymmetricCipherKeyPair(publicKey, privateKey);
	}
}
