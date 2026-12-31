namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1ia5String = Org.BouncyCastle.Asn1.Asn1ia5String;

public partial class SPuri {
	private Asn1ia5String uri;

	public static SPuri GetInstance(object obj) {
		if (obj is SPuri) {
			return (SPuri)obj;
		}
		else if (obj is Asn1ia5String) {
			return new SPuri(Asn1ia5String.GetInstance(obj));
		}
		return null;
	}

	public SPuri(Asn1ia5String uri) {
		this.uri = uri;
	}

	public virtual Asn1ia5String UriIA5 {
		get {
			return uri;
		}
	}

	/// <summary>
	/// <code>
	/// SPuri ::= IA5String
	/// </code>
	/// </summary>
	public virtual Asn1Object ToASN1Primitive() {
		return uri.ToAsn1Object();
	}
}
