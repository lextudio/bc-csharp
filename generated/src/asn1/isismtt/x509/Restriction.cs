namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;

/*
 * Some other restriction regarding the usage of this certificate.
 *
 * <pre>
 *  RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
 * </pre>
 */
public partial class Restriction : Asn1Encodable {
	private DirectoryString restriction;

	public static Restriction GetInstance(object obj) {
		if (obj is Restriction) {
			return (Restriction)obj;
		}
		if (obj != null) {
			return new Restriction(DirectoryString.GetInstance(obj));
		}
		return null;
	}

	/*
	 * Constructor from DirectoryString.
	 * <p>
	 * The DirectoryString is of type RestrictionSyntax:
	 * <pre>
	 *      RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
	 * </pre>
	 * </p>
	 * @param restriction A DirectoryString.
	 */
	private Restriction(DirectoryString restriction) {
		this.restriction = restriction;
	}

	/*
	 * Constructor from a given details.
	 *
	 * @param restriction The describtion of the restriction.
	 */
	public Restriction(string restriction) {
		this.restriction = new DirectoryString(restriction);
	}

	public virtual DirectoryString GetRestriction() {
		return restriction;
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <p>
	 * Returns:
	 * <pre>
	 *      RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
	 * </pre>
	 *
	 * @return a DERObject
	 */
	public override Asn1Object ToAsn1Object() {
		return restriction.ToAsn1Object();
	}
}
