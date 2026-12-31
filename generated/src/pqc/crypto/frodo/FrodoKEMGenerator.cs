namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoKEMGenerator : IEncapsulatedSecretGenerator {
	// the source of randomness
	private readonly SecureRandom sr;

	public FrodoKEMGenerator(SecureRandom random) {
		this.sr = random;
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		FrodoPublicKeyParameters key = (FrodoPublicKeyParameters)recipientKey;
		FrodoEngine engine = key.Parameters.Engine;
		byte[] cipher_text = new byte[engine.CipherTextSize];
		byte[] sessionKey = new byte[engine.SessionKeySize];
		engine.kem_enc(cipher_text, sessionKey, key.GetPublicKey(), sr);
		return new SecretWithEncapsulationImpl(sessionKey, cipher_text);
	}
}
