namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using IEncapsulatedSecretGenerator = Org.BouncyCastle.Crypto.IEncapsulatedSecretGenerator;
using ISecretWithEncapsulation = Org.BouncyCastle.Crypto.ISecretWithEncapsulation;
using SecretWithEncapsulationImpl = Org.BouncyCastle.Pqc.Crypto.Utilities.SecretWithEncapsulationImpl;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>
/// Deprecated. the standardised Classic McEliece KEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see org.bouncycastle.crypto.params.CMCEParameters and org.bouncycastle.jcajce.spec.CMCEParameterSpec). This is the legacy NIST round 3 (non-pc, incl. mceliece348864) implementation, retained for backwards compatibility.
/// </remarks>
public partial class CmceKemGenerator : IEncapsulatedSecretGenerator {
	// the source of randomness
	private readonly SecureRandom sr;

	public CmceKemGenerator(SecureRandom random) {
		this.sr = random;
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey) {
		CmcePublicKeyParameters key = (CmcePublicKeyParameters)recipientKey;
		CmceEngine engine = key.Parameters.GetEngine();
		return GenerateEncapsulated(recipientKey, engine.GetDefaultSessionKeySize());
	}

	public virtual ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey, int sessionKeySizeInBits) {
		CmcePublicKeyParameters key = (CmcePublicKeyParameters)recipientKey;
		CmceEngine engine = key.Parameters.GetEngine();
		byte[] cipher_text = new byte[engine.GetCipherTextSize()];
		byte[] sessionKey = new byte[sessionKeySizeInBits / 8];
		// document as 32 - l/8  - Section 2.5.2
		engine.Kem_enc(cipher_text, sessionKey, key.GetPublicKey(), sr);
		return new SecretWithEncapsulationImpl(sessionKey, cipher_text);
	}
}
