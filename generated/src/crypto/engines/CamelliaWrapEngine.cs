namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/*
 * An implementation of the Camellia key wrapper based on RFC 3657/RFC 3394.
 * <p>
 * For further details see: <a href="https://www.ietf.org/rfc/rfc3657.txt">https://www.ietf.org/rfc/rfc3657.txt</a>.
 */
public partial class CamelliaWrapEngine : Rfc3394WrapEngine {
	public CamelliaWrapEngine() : base(new CamelliaEngine()) {
	}
}
