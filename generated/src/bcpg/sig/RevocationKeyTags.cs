namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;

/*
 * Revocation Key Class values.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.2.3.15">
 *     RFC4880 - Revocation Key</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-revocation-key">
 *     RFC9580 - Revocation Key</a>
 */
public partial interface IRevocationKeyTags {
	public const byte CLASS_DEFAULT = unchecked((byte)(0x80));

	/*
	 * The revocation information is sensitive.
	 */
	public const byte CLASS_SENSITIVE = unchecked((byte)(0x40));
}
