namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private FrodoKeyGenerationParameters frodoParams;

	private int n;

	private int D;

	private int B;

	private SecureRandom random;

	private void Initialize(KeyGenerationParameters param) {
		this.frodoParams = (FrodoKeyGenerationParameters)param;
		this.random = param.Random;
		this.n = this.frodoParams.Parameters.N;
		this.D = this.frodoParams.Parameters.D;
		this.B = this.frodoParams.Parameters.B;
	}

	private AsymmetricCipherKeyPair GenKeyPair() {
		FrodoEngine engine = frodoParams.Parameters.Engine;
		byte[] sk = new byte[engine.PrivateKeySize];
		byte[] pk = new byte[engine.PublicKeySize];
		engine.kem_keypair(pk, sk, random);
		FrodoPublicKeyParameters pubKey = new FrodoPublicKeyParameters(frodoParams.Parameters, pk);
		FrodoPrivateKeyParameters privKey = new FrodoPrivateKeyParameters(frodoParams.Parameters, sk);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}

	public virtual void Init(KeyGenerationParameters param) {
		this.Initialize(param);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		return GenKeyPair();
	}
}
