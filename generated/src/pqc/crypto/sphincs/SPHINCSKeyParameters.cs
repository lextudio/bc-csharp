namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SphincsKeyParameters : AsymmetricKeyParameter {
	/*
	 * Use SHA512-256 for the tree generation function.
	 */
	public const string SHA512_256 = "SHA-512/256";

	/*
	 * Use SHA3-256 for the tree generation function.
	 */
	public const string SHA3_256 = "SHA3-256";

	private readonly string treeDigest;

	protected SphincsKeyParameters(bool isPrivateKey, string treeDigest) : base(isPrivateKey) {
		this.treeDigest = treeDigest;
	}

	public virtual string GetTreeDigest() {
		return treeDigest;
	}
}
