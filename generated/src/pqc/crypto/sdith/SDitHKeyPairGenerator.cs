namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class SDitHKeyPairGenerator : IAsymmetricCipherKeyPairGenerator {
	private SDitHParameters parameters;

	private SecureRandom random;

	public virtual void Init(KeyGenerationParameters param) {
		SDitHKeyGenerationParameters p = (SDitHKeyGenerationParameters)param;
		this.parameters = p.GetParameters();
		this.random = p.Random;
	}

	public virtual AsymmetricCipherKeyPair GenerateKeyPair() {
		SDitHEngine engine = new SDitHEngine(parameters, random);
		byte[][] kp = parameters.Variant == SDitHParameters.VariantThreshold ? engine.GenerateKeyPairThreshold() : engine.GenerateKeyPair();
		byte[] pkBytes = kp[0];
		byte[] skBytes = kp[1];
		byte[] mSeed = kp[2];
		int seedSize = parameters.SeedSize;
		int ySize = parameters.YSize;
		int k = parameters.K;
		int qp = parameters.D * parameters.Wd;
		byte[] hASeed = Arrays.CopyOfRange(skBytes, 0, seedSize);
		byte[] y = Arrays.CopyOfRange(skBytes, seedSize, seedSize + ySize);
		byte[] sA = Arrays.CopyOfRange(skBytes, seedSize + ySize, seedSize + ySize + k);
		byte[] qPoly = Arrays.CopyOfRange(skBytes, seedSize + ySize + k, seedSize + ySize + k + qp);
		byte[] pPoly = Arrays.CopyOfRange(skBytes, seedSize + ySize + k + qp, seedSize + ySize + k + 2 * qp);
		SDitHPublicKeyParameters pub = new SDitHPublicKeyParameters(parameters, pkBytes);
		SDitHPrivateKeyParameters priv = new SDitHPrivateKeyParameters(parameters, mSeed, hASeed, y, sA, qPoly, pPoly);
		return new AsymmetricCipherKeyPair(pub, priv);
	}
}
