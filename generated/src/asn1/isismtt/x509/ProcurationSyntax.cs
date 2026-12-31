namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using IssuerSerial = Org.BouncyCastle.Asn1.X509.IssuerSerial;

/// <summary>
/// Attribute to indicate that the certificate holder may sign in the name of a
/// third person.
/// </summary>
/// <remarks>
/// <para>
/// ISIS-MTT PROFILE: The corresponding ProcurationSyntax contains either the
/// name of the person who is represented (subcomponent thirdPerson) or a
/// reference to his/her base certificate (in the component signingFor,
/// subcomponent certRef), furthermore the optional components country and
/// typeSubstitution to indicate the country whose laws apply, and respectively
/// the type of procuration (e.g. manager, procuration, custody).
/// </para><para>
/// ISIS-MTT PROFILE: The GeneralName MUST be of type directoryName and MAY only
/// contain: - RFC3039 attributes, except pseudonym (countryName, commonName,
/// surname, givenName, serialNumber, organizationName, organizationalUnitName,
/// stateOrProvincename, localityName, postalAddress) and - SubjectDirectoryName
/// attributes (title, dateOfBirth, placeOfBirth, gender, countryOfCitizenship,
/// countryOfResidence and NameAtBirth).
///
/// <code>
///               ProcurationSyntax ::= SEQUENCE {
///                 country [1] EXPLICIT PrintableString(SIZE(2)) OPTIONAL,
///                 typeOfSubstitution [2] EXPLICIT DirectoryString (SIZE(1..128)) OPTIONAL,
///                 signingFor [3] EXPLICIT SigningFor
///               }
///
///               SigningFor ::= CHOICE
///               {
///                 thirdPerson GeneralName,
///                 certRef IssuerSerial
///               }
/// </code></para>
/// </remarks>
public partial class ProcurationSyntax : Asn1Encodable {
	private string country;

	private DirectoryString typeOfSubstitution;

	private GeneralName thirdPerson;

	private IssuerSerial certRef;

	public static ProcurationSyntax GetInstance(object obj) {
		if (obj == null || obj is ProcurationSyntax) {
			return (ProcurationSyntax)obj;
		}
		if (obj is Asn1Sequence) {
			return new ProcurationSyntax((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// The sequence is of type ProcurationSyntax:
	/// <code>
	///               ProcurationSyntax ::= SEQUENCE {
	///                 country [1] EXPLICIT PrintableString(SIZE(2)) OPTIONAL,
	///                 typeOfSubstitution [2] EXPLICIT DirectoryString (SIZE(1..128)) OPTIONAL,
	///                 signingFor [3] EXPLICIT SigningFor
	///               }
	///
	///               SigningFor ::= CHOICE
	///               {
	///                 thirdPerson GeneralName,
	///                 certRef IssuerSerial
	///               }
	/// </code>
	/// </remarks>
	private ProcurationSyntax(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		// country [1] and typeOfSubstitution [2], each optional, then signingFor [3], in that order
		int lastTagNo = -1;
		Enumeration<object> e = seq.Objects;
		while (e.HasMoreElements()) {
			Asn1TaggedObject o = Asn1TaggedObject.GetContextInstance(e.NextElement());
			int tagNo = o.TagNo;
			if (tagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tagNo + "] repeated or out of order");
			}
			lastTagNo = tagNo;
			switch (tagNo) {
			case 1:
				country = Asn1PrintableString.GetInstance(o, true).String;
				break;
			case 2:
				typeOfSubstitution = DirectoryString.GetInstance(o, true);
				break;
			case 3:
				Asn1Encodable signingFor = o.ExplicitBaseObject;
				if (signingFor is Asn1TaggedObject) {
					thirdPerson = GeneralName.GetInstance(signingFor);
				}
				else {
					certRef = IssuerSerial.GetInstance(signingFor);
				}
				break;
			default:
				throw new System.ArgumentException("Bad tag number: " + o.TagNo);
			}
		}
		if (thirdPerson == null && certRef == null) {
			throw new System.ArgumentException("signingFor missing");
		}
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="country">The country code whose laws apply.</param>
	/// <param name="typeOfSubstitution">The type of procuration.</param>
	/// <param name="certRef">Reference to certificate of the person who is represented.</param>
	/// <remarks>
	/// Either <c>generalName</c> or <c>certRef</c> MUST be
	/// <c>null</c>.
	/// </remarks>
	public ProcurationSyntax(string country, DirectoryString typeOfSubstitution, IssuerSerial certRef) {
		this.country = country;
		this.typeOfSubstitution = typeOfSubstitution;
		this.thirdPerson = null;
		this.certRef = certRef;
	}

	/// <summary>Constructor from a given details.</summary>
	/// <param name="country">The country code whose laws apply.</param>
	/// <param name="typeOfSubstitution">The type of procuration.</param>
	/// <param name="thirdPerson">The GeneralName of the person who is represented.</param>
	/// <remarks>
	/// Either <c>generalName</c> or <c>certRef</c> MUST be
	/// <c>null</c>.
	/// </remarks>
	public ProcurationSyntax(string country, DirectoryString typeOfSubstitution, GeneralName thirdPerson) {
		this.country = country;
		this.typeOfSubstitution = typeOfSubstitution;
		this.thirdPerson = thirdPerson;
		this.certRef = null;
	}

	public virtual string Country {
		get {
			return country;
		}
	}

	public virtual DirectoryString TypeOfSubstitution {
		get {
			return typeOfSubstitution;
		}
	}

	public virtual GeneralName ThirdPerson {
		get {
			return thirdPerson;
		}
	}

	public virtual IssuerSerial CertRef {
		get {
			return certRef;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///               ProcurationSyntax ::= SEQUENCE {
	///                 country [1] EXPLICIT PrintableString(SIZE(2)) OPTIONAL,
	///                 typeOfSubstitution [2] EXPLICIT DirectoryString (SIZE(1..128)) OPTIONAL,
	///                 signingFor [3] EXPLICIT SigningFor
	///               }
	///
	///               SigningFor ::= CHOICE
	///               {
	///                 thirdPerson GeneralName,
	///                 certRef IssuerSerial
	///               }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(3);
		if (country != null) {
			vec.Add(new DerTaggedObject(true, 1, new DerPrintableString(country, true)));
		}
		if (typeOfSubstitution != null) {
			vec.Add(new DerTaggedObject(true, 2, typeOfSubstitution));
		}
		if (thirdPerson != null) {
			vec.Add(new DerTaggedObject(true, 3, thirdPerson));
		}
		else {
			vec.Add(new DerTaggedObject(true, 3, certRef));
		}
		return new DerSequence(vec);
	}
}
