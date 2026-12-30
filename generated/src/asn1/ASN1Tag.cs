namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public sealed partial class Asn1Tag {
	internal static Asn1Tag Create(int tagClass, int tagNumber) {
		return new Asn1Tag(tagClass, tagNumber);
	}

	private readonly int m_tagClass;

	private readonly int tagNumber;

	private Asn1Tag(int tagClass, int tagNumber) {
		this.m_tagClass = tagClass;
		this.tagNumber = tagNumber;
	}

	internal int TagClass {
		get {
			return m_tagClass;
		}
	}

	internal int GetTagNumber() {
		return tagNumber;
	}
}
