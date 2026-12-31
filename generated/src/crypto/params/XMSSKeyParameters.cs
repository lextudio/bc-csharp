namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class XmssKeyParameters : AsymmetricKeyParameter {
	public const string Sha256 = "SHA-256";

	public const string Sha512 = "SHA-512";

	public const string Shake128 = "SHAKE128";

	public const string Shake256 = "SHAKE256";

	public const string Shake256Len = "SHAKE256-LEN";

	private readonly string treeDigest;

	public XmssKeyParameters(bool isPrivateKey, string treeDigest) : base(isPrivateKey) {
		this.treeDigest = treeDigest;
	}

	public virtual string TreeDigest {
		get {
			return treeDigest;
		}
	}
}
