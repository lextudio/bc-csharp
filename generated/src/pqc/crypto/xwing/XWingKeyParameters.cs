namespace Org.BouncyCastle.Pqc.Crypto.Xwing;

using Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

public partial class XWingKeyParameters : AsymmetricKeyParameter {
	internal XWingKeyParameters(bool isPrivate) : base(isPrivate) {
	}
}
