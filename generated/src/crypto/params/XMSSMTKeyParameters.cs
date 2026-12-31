namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class XmssmtKeyParameters : AsymmetricKeyParameter {
	private readonly string treeDigest;

	public XmssmtKeyParameters(bool isPrivateKey, string treeDigest) : base(isPrivateKey) {
		this.treeDigest = treeDigest;
	}

	public virtual string TreeDigest {
		get {
			return treeDigest;
		}
	}
}
