namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/// <summary>An implementation of the SEED key wrapper based on RFC 4010/RFC 3394.</summary>
/// <remarks>
/// For further details see: <see href="https://www.ietf.org/rfc/rfc4010.txt">https://www.ietf.org/rfc/rfc4010.txt</see>.
/// </remarks>
public partial class SeedWrapEngine : Rfc3394WrapEngine {
	public SeedWrapEngine() : base(new SeedEngine()) {
	}
}
