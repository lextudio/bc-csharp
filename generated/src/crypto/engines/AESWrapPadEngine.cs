namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

public partial class AesWrapPadEngine : Rfc5649WrapEngine {
	public AesWrapPadEngine() : base(AesEngine.NewInstance()) {
	}
}
