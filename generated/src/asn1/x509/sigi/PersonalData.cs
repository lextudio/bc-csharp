namespace Org.BouncyCastle.Asn1.X509.SigI;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1GeneralizedTime = Org.BouncyCastle.Asn1.Asn1GeneralizedTime;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/*
 * Contains personal data for the otherName field in the subjectAltNames
 * extension.
 *
 * <pre>
 *     PersonalData ::= SEQUENCE {
 *       nameOrPseudonym NameOrPseudonym,
 *       nameDistinguisher [0] INTEGER OPTIONAL,
 *       dateOfBirth [1] GeneralizedTime OPTIONAL,
 *       placeOfBirth [2] DirectoryString OPTIONAL,
 *       gender [3] PrintableString OPTIONAL,
 *       postalAddress [4] DirectoryString OPTIONAL
 *       }
 * </pre>
 *
 * @see org.bouncycastle.asn1.x509.sigi.NameOrPseudonym
 * @see org.bouncycastle.asn1.x509.sigi.SigIObjectIdentifiers
 */
public partial class PersonalData : Asn1Encodable {
	private global::Org.BouncyCastle.Asn1.X509.SigI.NameOrPseudonym nameOrPseudonym;

	private BigInteger nameDistinguisher;

	private Asn1GeneralizedTime dateOfBirth;

	private DirectoryString placeOfBirth;

	private string gender;

	private DirectoryString postalAddress;

	public static PersonalData GetInstance(object obj) {
		if (obj == null || obj is PersonalData) {
			return (PersonalData)obj;
		}
		if (obj is Asn1Sequence) {
			return new PersonalData((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/*
	 * Constructor from ASN1Sequence.
	 * <p>
	 * The sequence is of type NameOrPseudonym:
	 * <pre>
	 *     PersonalData ::= SEQUENCE {
	 *       nameOrPseudonym NameOrPseudonym,
	 *       nameDistinguisher [0] INTEGER OPTIONAL,
	 *       dateOfBirth [1] GeneralizedTime OPTIONAL,
	 *       placeOfBirth [2] DirectoryString OPTIONAL,
	 *       gender [3] PrintableString OPTIONAL,
	 *       postalAddress [4] DirectoryString OPTIONAL
	 *       }
	 * </pre>
	 * </p>
	 * @param seq The ASN.1 sequence.
	 */
	private PersonalData(Asn1Sequence seq) {
		if (seq.Count < 1) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.GetObjects();
		nameOrPseudonym = global::Org.BouncyCastle.Asn1.X509.SigI.NameOrPseudonym.GetInstance(e.NextElement());
		// nameDistinguisher [0] .. postalAddress [4], each optional, in that order
		int lastTagNo = -1;
		while (e.HasMoreElements()) {
			Asn1TaggedObject o = Asn1TaggedObject.GetInstance(e.NextElement(), IBerTags.CONTEXT_SPECIFIC);
			int tag = o.TagNo;
			if (tag <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tag + "] repeated or out of order");
			}
			lastTagNo = tag;
			switch (tag) {
			case 0:
				nameDistinguisher = DerInteger.GetInstance(o, false).Value;
				break;
			case 1:
				dateOfBirth = Asn1GeneralizedTime.GetInstance(o, false);
				break;
			case 2:
				placeOfBirth = DirectoryString.GetInstance(o, true);
				break;
			case 3:
				gender = Asn1PrintableString.GetInstance(o, false).GetString();
				break;
			case 4:
				postalAddress = DirectoryString.GetInstance(o, true);
				break;
			default:
				throw new System.ArgumentException("Bad tag number: " + o.TagNo);
			}
		}
	}

	/*
	 * Constructor from a given details.
	 *
	 * @param nameOrPseudonym   Name or pseudonym.
	 * @param nameDistinguisher Name distinguisher.
	 * @param dateOfBirth       Date of birth.
	 * @param placeOfBirth      Place of birth.
	 * @param gender            Gender.
	 * @param postalAddress     Postal Address.
	 */
	public PersonalData(global::Org.BouncyCastle.Asn1.X509.SigI.NameOrPseudonym nameOrPseudonym, BigInteger nameDistinguisher, Asn1GeneralizedTime dateOfBirth, DirectoryString placeOfBirth, string gender, DirectoryString postalAddress) {
		this.nameOrPseudonym = nameOrPseudonym;
		this.dateOfBirth = dateOfBirth;
		this.gender = gender;
		this.nameDistinguisher = nameDistinguisher;
		this.postalAddress = postalAddress;
		this.placeOfBirth = placeOfBirth;
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.SigI.NameOrPseudonym NameOrPseudonym {
		get {
			return nameOrPseudonym;
		}
	}

	public virtual BigInteger NameDistinguisher {
		get {
			return nameDistinguisher;
		}
	}

	public virtual Asn1GeneralizedTime DateOfBirth {
		get {
			return dateOfBirth;
		}
	}

	public virtual DirectoryString PlaceOfBirth {
		get {
			return placeOfBirth;
		}
	}

	public virtual string Gender {
		get {
			return gender;
		}
	}

	public virtual DirectoryString PostalAddress {
		get {
			return postalAddress;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <p>
	 * Returns:
	 * <pre>
	 *     PersonalData ::= SEQUENCE {
	 *       nameOrPseudonym NameOrPseudonym,
	 *       nameDistinguisher [0] INTEGER OPTIONAL,
	 *       dateOfBirth [1] GeneralizedTime OPTIONAL,
	 *       placeOfBirth [2] DirectoryString OPTIONAL,
	 *       gender [3] PrintableString OPTIONAL,
	 *       postalAddress [4] DirectoryString OPTIONAL
	 *       }
	 * </pre>
	 *
	 * @return a DERObject
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(6);
		vec.Add(nameOrPseudonym);
		if (nameDistinguisher != null) {
			vec.Add(new DerTaggedObject(false, 0, new DerInteger(nameDistinguisher)));
		}
		if (dateOfBirth != null) {
			vec.Add(new DerTaggedObject(false, 1, dateOfBirth));
		}
		if (placeOfBirth != null) {
			vec.Add(new DerTaggedObject(true, 2, placeOfBirth));
		}
		if (gender != null) {
			vec.Add(new DerTaggedObject(false, 3, new DerPrintableString(gender, true)));
		}
		if (postalAddress != null) {
			vec.Add(new DerTaggedObject(true, 4, postalAddress));
		}
		return new DerSequence(vec);
	}
}
