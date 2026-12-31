namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;

/// <summary>Revocation reason tags.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.23"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-reason-for-revocation"/>
public partial interface IRevocationReasonTags {
	public const byte NoReason = 0;

	// No reason specified (key revocations or cert revocations)
	public const byte KeySuperseded = 1;

	// Key is superseded (key revocations)
	public const byte KeyCompromised = 2;

	// Key material has been compromised (key revocations)
	public const byte KeyRetired = 3;

	// Key is retired and no longer used (key revocations)
	public const byte UserNoLongerValid = 32;
}
