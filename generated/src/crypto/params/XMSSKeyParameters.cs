namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class XmssKeyParameters : AsymmetricKeyParameter {
	public const string SHA_256 = "SHA-256";

	public const string SHA_512 = "SHA-512";

	public const string SHAKE128 = "SHAKE128";

	public const string SHAKE256 = "SHAKE256";

	public const string SHAKE256_LEN = "SHAKE256-LEN";

	private readonly string treeDigest;

	public XmssKeyParameters(bool isPrivateKey, string treeDigest) : base(isPrivateKey) {
		this.treeDigest = treeDigest;
	}

	public virtual string GetTreeDigest() {
		return treeDigest;
	}
}
