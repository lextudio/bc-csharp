namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using ImageAttribute = Org.BouncyCastle.Bcpg.Attr.ImageAttribute;
using UserAttributeSubpacket = Org.BouncyCastle.Bcpg.UserAttributeSubpacket;

public partial class PgpUserAttributeSubpacketVectorGenerator {
	private List<object> list = new ArrayList<object>();

	public virtual void SetImageAttribute(int imageType, byte[] imageData) {
		if (imageData == null) {
			throw new System.ArgumentException("attempt to set null image");
		}
		list.Add(new ImageAttribute(imageType, imageData));
	}

	public virtual PgpUserAttributeSubpacketVector Generate() {
		return new PgpUserAttributeSubpacketVector((UserAttributeSubpacket[])list.ToArray(new UserAttributeSubpacket[list.Size()]));
	}
}
