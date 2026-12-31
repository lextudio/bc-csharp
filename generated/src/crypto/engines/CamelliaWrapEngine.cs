namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

/// <summary>An implementation of the Camellia key wrapper based on RFC 3657/RFC 3394.</summary>
/// <remarks>
/// For further details see: <see href="https://www.ietf.org/rfc/rfc3657.txt">https://www.ietf.org/rfc/rfc3657.txt</see>.
/// </remarks>
public partial class CamelliaWrapEngine : Rfc3394WrapEngine {
	public CamelliaWrapEngine() : base(new CamelliaEngine()) {
	}
}
