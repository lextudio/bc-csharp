namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;

/// <summary>
/// Some other information of non-restrictive nature regarding the usage of this
/// certificate.
/// </summary>
/// <remarks>
/// <code>
///    AdditionalInformationSyntax ::= DirectoryString (SIZE(1..2048))
/// </code>
/// </remarks>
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

	/// <summary>Constructor from a given details.</summary>
	/// <param name="information">The description of the information.</param>
	public AdditionalInformationSyntax(string information) : this(new DirectoryString(information)) {
	}

	public virtual DirectoryString Information {
		get {
			return information;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///   AdditionalInformationSyntax ::= DirectoryString (SIZE(1..2048))
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return information.ToAsn1Object();
	}
}
