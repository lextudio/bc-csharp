namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <remarks>
/// Deprecated. the standardised Classic McEliece KEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see org.bouncycastle.crypto.params.CMCEParameters and org.bouncycastle.jcajce.spec.CMCEParameterSpec). This is the legacy NIST round 3 (non-pc, incl. mceliece348864) implementation, retained for backwards compatibility.
/// </remarks>
public partial class CmceKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private CmceKeyGenerationParameters cmceParams;

	//    private int m;
	//
	//    private int n;
	//
	//    private int t;
	private SecureRandom random;

	private void Initialize(KeyGenerationParameters param) {
		this.cmceParams = (CmceKeyGenerationParameters)param;
		this.random = param.Random;
		//        this.m = this.cmceParams.getParameters().getM();
		//        this.n = this.cmceParams.getParameters().getN();
		//        this.t = this.cmceParams.getParameters().getT();
	}

	private AsymmetricCipherKeyPair GenKeyPair() {
		CmceEngine engine = cmceParams.Parameters.GetEngine();
		byte[] sk = new byte[engine.GetPrivateKeySize()];
		byte[] pk = new byte[engine.GetPublicKeySize()];
		engine.Kem_keypair(pk, sk, random);
		CmcePublicKeyParameters pubKey = new CmcePublicKeyParameters(cmceParams.Parameters, pk);
		CmcePrivateKeyParameters privKey = new CmcePrivateKeyParameters(cmceParams.Parameters, sk);
		return new AsymmetricCipherKeyPair(pubKey, privKey);
	}

	public virtual void Init(KeyGenerationParameters param) {
		this.Initialize(param);
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		return GenKeyPair();
	}
}
