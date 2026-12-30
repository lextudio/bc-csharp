namespace Org.BouncyCastle.Crypto.Engines;

using Sharpen;

public partial class AriaWrapPadEngine : Rfc5649WrapEngine {
	public AriaWrapPadEngine() : base(new AriaEngine()) {
	}
}
