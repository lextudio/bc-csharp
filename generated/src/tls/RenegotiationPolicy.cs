namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Note that the values here are implementation-specific and arbitrary. It is recommended not to
/// depend on the particular values (e.g. serialization).
/// </summary>
public partial class RenegotiationPolicy {
	public const int Deny = 0;

	public const int Ignore = 1;

	public const int Accept = 2;
}
