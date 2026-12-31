namespace Org.BouncyCastle.Pqc.Crypto.Aimer;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Implementation of the AIMer asymmetric key pair generator following the AIMer signature scheme specifications.
/// </summary>
/// <remarks>
/// <para>
/// This generator produces <see cref="AIMerPublicKeyParameters"/> and <see cref="AIMerPrivateKeyParameters"/> based on the
/// AIMer algorithm parameters. The implementation follows the specification defined in the official AIMer
/// documentation and reference implementation.
/// </para>
///
/// <para>AIMer is a selected algorithm in the Korean Post-Quantum Cryptography (KPQC) project.
///
/// </para><para>References:</para>
/// <list type="bullet">
///   <item><description><see href="https://aimer-signature.org/">AIMer Official Website</see></description></item>
///   <item><description><see href="https://aimer-signature.org/docs/AIMer_Specification_v260130.pdf">AIMer Specification Document</see></description></item>
///   <item><description><see href="https://github.com/samsungsds-research-papers/AIMer">AIMer Reference Implementation (unavailable right now)</see></description></item>
/// </list>
/// </remarks>
public partial class AIMerKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private AIMerKeyGenerationParameters aimerKeyGenerationParameters;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters @params) {
		this.aimerKeyGenerationParameters = (AIMerKeyGenerationParameters)@params;
		this.random = @params.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		byte[] pk = new byte[aimerKeyGenerationParameters.GetParameters().PublicKeyBytes];
		byte[] sk = new byte[aimerKeyGenerationParameters.GetParameters().SecretKeyBytes];
		int AIM2_IV_SIZE = aimerKeyGenerationParameters.GetParameters().Aim2IVSize;
		int AIM2_NUM_BYTES_FIELD = aimerKeyGenerationParameters.GetParameters().Aim2NumBytesField;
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
