namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;

/*
 * Some other information of non-restrictive nature regarding the usage of this
 * certificate.
 *
 * <pre>
 *    AdditionalInformationSyntax ::= DirectoryString (SIZE(1..2048))
 * </pre>
 */
public partial class AdditionalInformationSyntax : Asn1Encodable {
	private DirectoryString information;

	public static AdditionalInformationSyntax GetInstance(object obj) {
		if (obj is AdditionalInformationSyntax) {
			return (AdditionalInformationSyntax)obj;
		}
		if (obj != null) {
			return new AdditionalInformationSyntax(DirectoryString.GetInstance(obj));
		}
		return null;
	}

	private AdditionalInformationSyntax(DirectoryString information) {
		this.information = information;
	}

	/*
	 * Constructor from a given details.
	 *
	 * @param information The description of the information.
	 */
	public AdditionalInformationSyntax(string information) : this(new DirectoryString(information)) {
	}

	public virtual DirectoryString Information {
		get {
			return information;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <p>
	 * Returns:
	 * <pre>
	 *   AdditionalInformationSyntax ::= DirectoryString (SIZE(1..2048))
	 * </pre>
	 *
	 * @return a DERObject
	 */
	public override Asn1Object ToAsn1Object() {
		return information.ToAsn1Object();
	}
}
