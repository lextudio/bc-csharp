namespace Org.BouncyCastle.Asn1.IsisMtt.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1PrintableString = Org.BouncyCastle.Asn1.Asn1PrintableString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerPrintableString = Org.BouncyCastle.Asn1.DerPrintableString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DirectoryString = Org.BouncyCastle.Asn1.X500.DirectoryString;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>Professions, specializations, disciplines, fields of activity, etc.</summary>
/// <seealso cref="AdmissionSyntax"/>
/// <remarks>
/// <code>
///               ProfessionInfo ::= SEQUENCE
///               {
///                 namingAuthority [0] EXPLICIT NamingAuthority OPTIONAL,
///                 professionItems SEQUENCE OF DirectoryString (SIZE(1..128)),
///                 professionOIDs SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
///                 registrationNumber PrintableString(SIZE(1..128)) OPTIONAL,
///                 addProfessionInfo OCTET STRING OPTIONAL
///               }
/// </code>
/// </remarks>
public partial class ProfessionInfo : Asn1Encodable {
	/// <summary>Rechtsanw�ltin</summary>
	public static readonly DerObjectIdentifier Rechtsanwltin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".1");

	/// <summary>Rechtsanwalt</summary>
	public static readonly DerObjectIdentifier Rechtsanwalt = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".2");

	/// <summary>Rechtsbeistand</summary>
	public static readonly DerObjectIdentifier Rechtsbeistand = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".3");

	/// <summary>Steuerberaterin</summary>
	public static readonly DerObjectIdentifier Steuerberaterin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".4");

	/// <summary>Steuerberater</summary>
	public static readonly DerObjectIdentifier Steuerberater = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".5");

	/// <summary>Steuerbevollm�chtigte</summary>
	public static readonly DerObjectIdentifier Steuerbevollmchtigte = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".6");

	/// <summary>Steuerbevollm�chtigter</summary>
	public static readonly DerObjectIdentifier Steuerbevollmchtigter = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".7");

	/// <summary>Notarin</summary>
	public static readonly DerObjectIdentifier Notarin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".8");

	/// <summary>Notar</summary>
	public static readonly DerObjectIdentifier Notar = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".9");

	/// <summary>Notarvertreterin</summary>
	public static readonly DerObjectIdentifier Notarvertreterin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".10");

	/// <summary>Notarvertreter</summary>
	public static readonly DerObjectIdentifier Notarvertreter = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".11");

	/// <summary>Notariatsverwalterin</summary>
	public static readonly DerObjectIdentifier Notariatsverwalterin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".12");

	/// <summary>Notariatsverwalter</summary>
	public static readonly DerObjectIdentifier Notariatsverwalter = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".13");

	/// <summary>Wirtschaftspr�ferin</summary>
	public static readonly DerObjectIdentifier Wirtschaftsprferin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".14");

	/// <summary>Wirtschaftspr�fer</summary>
	public static readonly DerObjectIdentifier Wirtschaftsprfer = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".15");

	/// <summary>Vereidigte Buchpr�ferin</summary>
	public static readonly DerObjectIdentifier VereidigteBuchprferin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".16");

	/// <summary>Vereidigter Buchpr�fer</summary>
	public static readonly DerObjectIdentifier VereidigterBuchprfer = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".17");

	/// <summary>Patentanw�ltin</summary>
	public static readonly DerObjectIdentifier Patentanwltin = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".18");

	/// <summary>Patentanwalt</summary>
	public static readonly DerObjectIdentifier Patentanwalt = new DerObjectIdentifier(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.IdIsisMttATNamingAuthoritiesRechtWirtschaftSteuern + ".19");

	private global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority namingAuthority;

	private Asn1Sequence professionItems;

	private Asn1Sequence professionOIDs;

	private string registrationNumber;

	private Asn1OctetString addProfessionInfo;

	public static ProfessionInfo GetInstance(object obj) {
		if (obj == null || obj is ProfessionInfo) {
			return (ProfessionInfo)obj;
		}
		if (obj is Asn1Sequence) {
			return new ProfessionInfo((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("illegal object in getInstance: " + obj.GetType().GetName());
	}

	/// <summary>Constructor from ASN1Sequence.</summary>
	/// <param name="seq">The ASN.1 sequence.</param>
	/// <remarks>
	/// <code>
	///               ProfessionInfo ::= SEQUENCE
	///               {
	///                 namingAuthority [0] EXPLICIT NamingAuthority OPTIONAL,
	///                 professionItems SEQUENCE OF DirectoryString (SIZE(1..128)),
	///                 professionOIDs SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
	///                 registrationNumber PrintableString(SIZE(1..128)) OPTIONAL,
	///                 addProfessionInfo OCTET STRING OPTIONAL
	///               }
	/// </code>
	/// </remarks>
	private ProfessionInfo(Asn1Sequence seq) {
		int count = seq.Count;
		if (count < 1 || count > 5) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		// namingAuthority [0] EXPLICIT OPTIONAL, professionItems, then professionOIDs,
		// registrationNumber and addProfessionInfo, each optional, in that order
		int i = 0;
		Asn1Encodable o = seq.GetObjectAt(i);
		if (o is Asn1TaggedObject) {
			if (((Asn1TaggedObject)o).TagNo != 0) {
				throw new System.ArgumentException("Bad tag number: " + ((Asn1TaggedObject)o).TagNo);
			}
			namingAuthority = global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority.GetInstance(Asn1TaggedObject.GetInstance(o, IBerTags.ContextSpecific, 0), true);
			i++;
		}
		if (i >= count) {
			throw new System.ArgumentException("professionItems missing");
		}
		professionItems = Asn1Sequence.GetInstance(seq.GetObjectAt(i++));
		if (i < count && seq.GetObjectAt(i) is Asn1Sequence) {
			professionOIDs = Asn1Sequence.GetInstance(seq.GetObjectAt(i++));
		}
		if (i < count && seq.GetObjectAt(i) is Asn1PrintableString) {
			registrationNumber = Asn1PrintableString.GetInstance(seq.GetObjectAt(i++)).String;
		}
		if (i < count && seq.GetObjectAt(i) is Asn1OctetString) {
			addProfessionInfo = Asn1OctetString.GetInstance(seq.GetObjectAt(i++));
		}
		if (i != count) {
			throw new System.ArgumentException("Bad object encountered: " + seq.GetObjectAt(i).GetType());
		}
	}

	/// <summary>Constructor from given details.</summary>
	/// <param name="namingAuthority">The naming authority.</param>
	/// <param name="professionItems">Directory strings of the profession.</param>
	/// <param name="professionOIDs">
	/// DERObjectIdentfier objects for the
	///                           profession.
	/// </param>
	/// <param name="registrationNumber">Registration number.</param>
	/// <param name="addProfessionInfo">Additional infos in encoded form.</param>
	/// <remarks>
	/// <c>professionItems</c> is mandatory, all other parameters are
	/// optional.
	/// </remarks>
	public ProfessionInfo(global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority namingAuthority, DirectoryString[] professionItems, DerObjectIdentifier[] professionOIDs, string registrationNumber, Asn1OctetString addProfessionInfo) {
		this.namingAuthority = namingAuthority;
		this.professionItems = new DerSequence(professionItems);
		if (professionOIDs != null) {
			this.professionOIDs = new DerSequence(professionOIDs);
		}
		this.registrationNumber = registrationNumber;
		this.addProfessionInfo = addProfessionInfo;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <returns>a DERObject</returns>
	/// <remarks>
	/// Returns:
	/// <code>
	///               ProfessionInfo ::= SEQUENCE
	///               {
	///                 namingAuthority [0] EXPLICIT NamingAuthority OPTIONAL,
	///                 professionItems SEQUENCE OF DirectoryString (SIZE(1..128)),
	///                 professionOIDs SEQUENCE OF OBJECT IDENTIFIER OPTIONAL,
	///                 registrationNumber PrintableString(SIZE(1..128)) OPTIONAL,
	///                 addProfessionInfo OCTET STRING OPTIONAL
	///               }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector vec = new Asn1EncodableVector(5);
		if (namingAuthority != null) {
			vec.Add(new DerTaggedObject(true, 0, namingAuthority));
		}
		vec.Add(professionItems);
		if (professionOIDs != null) {
			vec.Add(professionOIDs);
		}
		if (registrationNumber != null) {
			vec.Add(new DerPrintableString(registrationNumber, true));
		}
		if (addProfessionInfo != null) {
			vec.Add(addProfessionInfo);
		}
		return new DerSequence(vec);
	}

	/// <returns>Returns the addProfessionInfo.</returns>
	public virtual Asn1OctetString AddProfessionInfo {
		get {
			return addProfessionInfo;
		}
	}

	/// <returns>Returns the namingAuthority.</returns>
	public virtual global::Org.BouncyCastle.Asn1.IsisMtt.X509.NamingAuthority NamingAuthority {
		get {
			return namingAuthority;
		}
	}

	/// <value>Returns the professionItems.</value>
	public virtual DirectoryString[] ProfessionItems {
		get {
			DirectoryString[] items = new DirectoryString[professionItems.Count];
			int count = 0;
			for (Enumeration<object> e = professionItems.Objects; e.HasMoreElements(); ) {
				items[count++] = DirectoryString.GetInstance(e.NextElement());
			}
			return items;
		}
	}

	/// <value>Returns the professionOIDs.</value>
	public virtual DerObjectIdentifier[] ProfessionOids {
		get {
			if (professionOIDs == null) {
				return new DerObjectIdentifier[0];
			}
			DerObjectIdentifier[] oids = new DerObjectIdentifier[professionOIDs.Count];
			int count = 0;
			for (Enumeration<object> e = professionOIDs.Objects; e.HasMoreElements(); ) {
				oids[count++] = DerObjectIdentifier.GetInstance(e.NextElement());
			}
			return oids;
		}
	}

	/// <returns>Returns the registrationNumber.</returns>
	public virtual string RegistrationNumber {
		get {
			return registrationNumber;
		}
	}
}
