namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;

/// <summary>Revocation Key Class values.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.15"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-revocation-key"/>
public partial interface IRevocationKeyTags {
	public const byte ClassDefault = unchecked((byte)(0x80));

	/// <summary>The revocation information is sensitive.</summary>
	public const byte ClassSensitive = unchecked((byte)(0x40));
}
