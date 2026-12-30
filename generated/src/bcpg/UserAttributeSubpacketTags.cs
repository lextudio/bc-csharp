namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Basic PGP user attribute sub-packet tag types.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.12">
 *     RFC4880 - User Attribute Packet</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9580.html#name-user-attribute-packet-type-">
 *     RFC9580 - User Attribute Packet</a>
 */
public partial interface IUserAttributeSubpacketTags {
	/*
	 * Tag for an {@link org.bouncycastle.bcpg.attr.ImageAttribute}.
	 */
	public const int IMAGE_ATTRIBUTE = 1;
}
