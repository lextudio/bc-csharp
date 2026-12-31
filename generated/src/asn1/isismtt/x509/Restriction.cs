namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;

/// <summary>Some other restriction regarding the usage of this certificate.</summary>
/// <remarks>
/// <code>
///  RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
/// </code>
/// </remarks>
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

	/// <summary>Constructor from DirectoryString.</summary>
	/// <param name="restriction">A DirectoryString.</param>
	/// <remarks>
	/// The DirectoryString is of type RestrictionSyntax:
	/// <code>
	///      RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
	/// </code>
	/// </remarks>
	private Restriction(DirectoryString restriction) {
		this.restriction = restriction;
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="restriction">The describtion of the restriction.</param>
	public Restriction(string restriction) {
		this.restriction = new DirectoryString(restriction);
	}

	public virtual DirectoryString GetRestriction() {
		return restriction;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///      RestrictionSyntax ::= DirectoryString (SIZE(1..1024))
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return restriction.ToAsn1Object();
	}
}
