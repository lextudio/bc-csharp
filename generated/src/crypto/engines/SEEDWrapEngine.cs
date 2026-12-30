namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/*
 * An implementation of the SEED key wrapper based on RFC 4010/RFC 3394.
 * <p>
 * For further details see: <a href="https://www.ietf.org/rfc/rfc4010.txt">https://www.ietf.org/rfc/rfc4010.txt</a>.
 */
public partial class SeedWrapEngine : Rfc3394WrapEngine {
	public SeedWrapEngine() : base(new SeedEngine()) {
	}
}
