namespace Org.BouncyCastle.Pqc.Crypto.Ntruplus;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// Implementation of the NTRU+ asymmetric key pair generator following the NTRU+ KEM specifications.
/// </summary>
/// <remarks>
/// <para>
/// This generator produces <see cref="NtruPlusPublicKeyParameters"/> and <see cref="NtruPlusPrivateKeyParameters"/>
/// based on the chosen NTRU+ algorithm parameters. The implementation follows the specification
/// defined in the official NTRU+ documentation and reference implementation.
/// </para>
/// <para>
/// NTRU+ is a key encapsulation mechanism (KEM) and public key encryption (PKE) scheme based on
/// structured lattices. It was selected as a final algorithm in the Korean Post-Quantum Cryptography
/// Competition (KpqC).
/// </para>
///
/// <para>References:</para>
/// <list type="bullet">
///   <item><description><see href="https://sites.google.com/view/ntruplus/home">NTRU+ Official Website</see></description></item>
///   <item><description><see href="https://github.com/ntruplus/ntruplus">NTRU+ Reference Implementation (C)</see></description></item>
///   <item><description><see href="https://drive.google.com/file/d/1jEECOq-pD1mdgu-9MPFkucCaeK11C4Bz/view?usp=sharing">NTRU+ Submission Document (KpqC Round 2)</see></description></item>
/// </list>
/// </remarks>
public partial class NtruPlusKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private NtruPlusParameters @params;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		this.@params = ((NtruPlusKeyGenerationParameters)param).GetParameters();
		this.random = param.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		byte[] pk = new byte[@params.PublicKeyBytes];
		byte[] sk = new byte[@params.SecretKeyBytes];
		NtruPlusEngine engine = new NtruPlusEngine(@params);
		byte[] coins = new byte[NtruPlusEngine.SSBytes];
		// NTRUPLUS_SYMBYTES
		int n = @params.N;
		// Create polynomial objects
		short[] f = new short[n];
		short[] finv = new short[n];
		short[] g = new short[n];
		short[] ginv = new short[n];
		// Generate f and finv (retry if f is not invertible)
		bool fInvertible;
		do {
			// Generate random bytes for the seed
			random.NextBytes(coins);
			fInvertible = (engine.Genf_derand(f, finv, coins) == 0);
		} while (!fInvertible);
		// Generate g and ginv (retry if g is not invertible)
		bool gInvertible;
		do {
			// Generate new random bytes for the seed
			random.NextBytes(coins);
			gInvertible = (engine.Geng_derand(g, ginv, coins) == 0);
		} while (!gInvertible);
		// Generate the actual key pair using the derived polynomials
		engine.Crypto_kem_keypair_derand(pk, sk, f, finv, g, ginv);
		return new AsymmetricCipherKeyPair(new NtruPlusPublicKeyParameters(@params, pk), new NtruPlusPrivateKeyParameters(@params, sk));
	}
}
