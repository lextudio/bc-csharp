namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Implementation of the FAEST asymmetric key pair generator following the FAEST
/// signature scheme specifications.
/// </summary>
/// <remarks>
/// <para>
/// This generator produces <see cref="FaestPublicKeyParameters"/> and <see cref="FaestPrivateKeyParameters"/>
/// based on the FAEST algorithm parameters. The secret signing key is an AES key, while the
/// public verification key is a plaintext–ciphertext pair obtained by encrypting a random message
/// under the signing key. The implementation follows the specification defined in the official
/// FAEST documentation and the reference C implementation.
/// </para>
///
/// <para>References:</para>
/// <list type="bullet">
///   <item><description><see href="https://faest.info/">FAEST Official Website</see></description></item>
///   <item><description><see href="https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/spec-files/faest-spec-round2-web.pdf">FAEST v2.0 Specification Document (NIST Round 2)</see></description></item>
///   <item><description><see href="https://github.com/faest-sign/faest-ref">FAEST Reference Implementation (C)</see></description></item>
/// </list>
/// </remarks>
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

	/// <summary>Generate a fresh FAEST key pair.</summary>
	/// <remarks>
	/// Side-channel note: the OWF-key validity check (low two bits not
	/// both set, matching upstream <c>faest_param.c:39-42</c>) is enforced by
	/// a rejection-sampling loop. The loop's iteration count therefore depends
	/// on bytes drawn from the supplied <c>java.security.SecureRandom</c> and
	/// is observable via timing. The information leaked is about the
	/// discarded DRBG draws, not the accepted OWF key, so the loop
	/// does not expose secret key bits. Callers that need to suppress even
	/// that signal can pass a deterministic / pre-conditioned random source.
	/// </remarks>
	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		if (!initialized) {
			throw new System.InvalidOperationException("FAEST key pair generator not initialized");
		}
		int lambdaBytes = @params.LambdaBytes;
		int owfInputBytes = @params.OwfInputSize;
		int owfOutputBytes = @params.OwfOutputSize;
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
		byte[] pk = new byte[@params.PkSize];
		JavaSystem.Arraycopy(owfInput, 0, pk, 0, owfInputBytes);
		JavaSystem.Arraycopy(owfOutput, 0, pk, owfInputBytes, owfOutputBytes);
		byte[] sk = new byte[@params.SkSize];
		JavaSystem.Arraycopy(owfInput, 0, sk, 0, owfInputBytes);
		JavaSystem.Arraycopy(owfKey, 0, sk, owfInputBytes, lambdaBytes);
		return new AsymmetricCipherKeyPair(new FaestPublicKeyParameters(@params, pk), new FaestPrivateKeyParameters(@params, sk));
	}
}
