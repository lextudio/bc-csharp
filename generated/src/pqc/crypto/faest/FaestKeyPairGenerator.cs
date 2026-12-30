namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * Implementation of the FAEST asymmetric key pair generator following the FAEST
 * signature scheme specifications.
 * <p>
 * This generator produces {@link FaestPublicKeyParameters} and {@link FaestPrivateKeyParameters}
 * based on the FAEST algorithm parameters. The secret signing key is an AES key, while the
 * public verification key is a plaintext–ciphertext pair obtained by encrypting a random message
 * under the signing key. The implementation follows the specification defined in the official
 * FAEST documentation and the reference C implementation.
 * </p>
 *
 * <p>References:</p>
 * <ul>
 *   <li><a href="https://faest.info/">FAEST Official Website</a></li>
 *   <li><a href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/faest-spec-round2-web.pdf">FAEST v2.0 Specification Document (NIST Round 2)</a></li>
 *   <li><a href="https://github.com/faest-sign/faest-ref">FAEST Reference Implementation (C)</a></li>
 * </ul>
 */
public partial class FaestKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private FaestParameters @params;

	private SecureRandom random;

	private bool initialized;

	public virtual void Init(KeyGenerationParameters param) {
		FaestKeyGenerationParameters fp = (FaestKeyGenerationParameters)param;
		this.@params = fp.GetParameters();
		this.random = fp.Random;
		this.initialized = true;
	}

	/*
	 * Generate a fresh FAEST key pair.
	 * <p>
	 * <b>Side-channel note:</b> the OWF-key validity check (low two bits not
	 * both set, matching upstream {@code faest_param.c:39-42}) is enforced by
	 * a rejection-sampling loop. The loop's iteration count therefore depends
	 * on bytes drawn from the supplied {@link java.security.SecureRandom} and
	 * is observable via timing. The information leaked is about the
	 * <em>discarded</em> DRBG draws, not the accepted OWF key, so the loop
	 * does not expose secret key bits. Callers that need to suppress even
	 * that signal can pass a deterministic / pre-conditioned random source.
	 */
	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		if (!initialized) {
			throw new System.InvalidOperationException("FAEST key pair generator not initialized");
		}
		int lambdaBytes = @params.GetLambdaBytes();
		int owfInputBytes = @params.GetOwfInputSize();
		int owfOutputBytes = @params.GetOwfOutputSize();
		byte[] owfKey = new byte[lambdaBytes];
		// Reject samples whose low two bits are both set — see class javadoc.
		while (true) {
			random.NextBytes(owfKey);
			if ((owfKey[0] & 0x03) != 0x03) {
				break;
			}
		}
		byte[] owfInput = new byte[owfInputBytes];
		random.NextBytes(owfInput);
		byte[] owfOutput = new byte[owfOutputBytes];
		Faest.Owf(owfKey, owfInput, owfOutput, @params);
		byte[] pk = new byte[@params.GetPkSize()];
		JavaSystem.Arraycopy(owfInput, 0, pk, 0, owfInputBytes);
		JavaSystem.Arraycopy(owfOutput, 0, pk, owfInputBytes, owfOutputBytes);
		byte[] sk = new byte[@params.GetSkSize()];
		JavaSystem.Arraycopy(owfInput, 0, sk, 0, owfInputBytes);
		JavaSystem.Arraycopy(owfKey, 0, sk, owfInputBytes, lambdaBytes);
		return new AsymmetricCipherKeyPair(new FaestPublicKeyParameters(@params, pk), new FaestPrivateKeyParameters(@params, sk));
	}
}
