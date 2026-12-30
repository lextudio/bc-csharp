namespace Org.BouncyCastle.Asn1.Ess;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;

public partial class ContentIdentifier : Asn1Encodable {
	internal Asn1OctetString value;

	public static ContentIdentifier GetInstance(object o) {
		if (o is ContentIdentifier) {
			return (ContentIdentifier)o;
		}
		else if (o != null) {
			return new ContentIdentifier(Asn1OctetString.GetInstance(o));
		}
		return null;
	}

	/*
	 * Create from OCTET STRING whose octets represent the identifier.
	 */
	private ContentIdentifier(Asn1OctetString value) {
		this.value = value;
	}

	/*
	 * Create from byte array representing the identifier.
	 */
	public ContentIdentifier(byte[] value) : this(new DerOctetString(value)) {
	}

	public virtual Asn1OctetString Value {
		get {
			return value;
		}
	}

	/*
	 * The definition of ContentIdentifier is
	 * <pre>
	 * ContentIdentifier ::=  OCTET STRING
	 * </pre>
	 * id-aa-contentIdentifier OBJECT IDENTIFIER ::= { iso(1)
	 *  member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9)
	 *  smime(16) id-aa(2) 7 }
	 */
	public override Asn1Object ToAsn1Object() {
		return value;
	}
}
