namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using ImageAttribute = Org.BouncyCastle.Bcpg.Attr.ImageAttribute;

/// <summary>Basic PGP user attribute sub-packet tag types.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.12"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-user-attribute-packet-type-"/>
public partial interface IUserAttributeSubpacketTags {
	/// <summary>Tag for an <see cref="ImageAttribute"/>.</summary>
	public const int ImageAttribute = 1;
}
