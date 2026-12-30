namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public abstract partial class RecordFormat {
	public const int TypeOffset = 0;

	public const int VersionOffset = 1;

	public const int LengthOffset = 3;

	public const int FragmentOffset = 5;
}
