namespace Org.BouncyCastle.Pqc.Crypto.Sphincs;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class SphincsKeyParameters : AsymmetricKeyParameter {
	/// <summary>Use SHA512-256 for the tree generation function.</summary>
	public const string Sha512_256 = "SHA-512/256";

	/// <summary>Use SHA3-256 for the tree generation function.</summary>
	public const string Sha3_256 = "SHA3-256";

	private readonly string treeDigest;

	protected SphincsKeyParameters(bool isPrivateKey, string treeDigest) : base(isPrivateKey) {
		this.treeDigest = treeDigest;
	}

	public virtual string TreeDigest {
		get {
			return treeDigest;
		}
	}
}
