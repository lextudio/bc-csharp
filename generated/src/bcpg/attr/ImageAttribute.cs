namespace Org.BouncyCastle.Bcpg.Attr;

using Org.BouncyCastle.Sharpen;
using IUserAttributeSubpacketTags = Org.BouncyCastle.Bcpg.IUserAttributeSubpacketTags;
using UserAttributeSubpacket = Org.BouncyCastle.Bcpg.UserAttributeSubpacket;

/// <summary>User-Attribute Subpacket used to encode an image, e.g. the user's avatar.</summary>
/// <seealso href="https://datatracker.ietf.org/doc/html/rfc4880#section-5.12.1"/>
/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-the-image-attribute-subpack"/>
public partial class ImageAttribute : UserAttributeSubpacket {
	public const int Jpeg = 1;

	private static readonly byte[] ZEROES = new byte[12];

	private int hdrLength;

	private int version;

	private int encoding;

	private byte[] imageData;

	public ImageAttribute(byte[] data) : this(false, data) {
	}

	public ImageAttribute(bool forceLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.UserAttributeSubpacketTag)(IUserAttributeSubpacketTags.ImageAttribute), forceLongLength, data) {
		if (data.Length < 4) {
			throw new System.ArgumentException("Malformed ImageAttribute. Data length too short: " + data.Length);
		}
		hdrLength = ((data[1] & 0xff) << 8) | (data[0] & 0xff);
		if (data.Length < hdrLength) {
			throw new System.ArgumentException("Malformed ImageAttribute. Header length exceeds data length.");
		}
		version = data[2] & 0xff;
		encoding = data[3] & 0xff;
		imageData = new byte[data.Length - hdrLength];
		JavaSystem.Arraycopy(data, hdrLength, imageData, 0, imageData.Length);
	}

	public ImageAttribute(int imageType, byte[] imageData) : this(ToByteArray(imageType, imageData)) {
	}

	private static byte[] ToByteArray(int imageType, byte[] imageData) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		try {
			bOut.Write(0x10);
			bOut.Write(0x00);
			bOut.Write(0x01);
			bOut.Write(imageType);
			bOut.Write(ZEROES);
			bOut.Write(imageData);
		}
		catch (System.IO.IOException e) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException("unable to encode to byte array!");
		}
		return bOut.ToByteArray();
	}

	public virtual int Version() {
		return version;
	}

	public virtual int Encoding {
		get {
			return encoding;
		}
	}

	public virtual byte[] ImageData {
		get {
			return imageData;
		}
	}
}
