namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class Sphincs256KeyGenerationParameters : KeyGenerationParameters {
	private readonly IDigest treeDigest;

	public Sphincs256KeyGenerationParameters(SecureRandom random, IDigest treeDigest) : base(random, Sphincs256Config.CRYPTO_PUBLICKEYBYTES * 8) {
		this.treeDigest = treeDigest;
	}

	public virtual IDigest TreeDigest {
		get {
			return treeDigest;
		}
	}
}
