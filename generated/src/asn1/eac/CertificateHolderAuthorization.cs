namespace Org.BouncyCastle.Asn1.Eac;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using Integers = Org.BouncyCastle.Utilities.Integers;

/// <summary>an Iso7816CertificateHolderAuthorization structure.</summary>
/// <remarks>
/// <code>
///  Certificate Holder Authorization ::= SEQUENCE {
///      // specifies the format and the rules for the evaluation of the authorization
///      // level
///      ASN1ObjectIdentifier        oid,
///      // access rights
///      ASN1TaggedObject            accessRights,
///  }
/// </code>
/// </remarks>
public partial class CertificateHolderAuthorization : Asn1Encodable {
	public static readonly DerObjectIdentifier id_role_EAC;

	public const int Cvca = 0xC0;

	public const int DvDomestic = 0x80;

	public const int DvForeign = 0x40;

	public const int Is = 0;

	public const int Radg4 = 0x02;

	//Read Access to DG4 (Iris)
	public const int Radg3 = 0x01;

	//Read Access to DG3 (fingerprint)
	internal static Map<object, object> RightsDecodeMap;

	internal static BidirectionalMap AuthorizationRole;

	private DerObjectIdentifier oid;

	private byte accessRights;

	public static string GetRoleDescription(int i) {
		return (string)AuthorizationRole.Get(Integers.ValueOf(i));
	}

	public static int GetFlag(string description) {
		int? i = (int?)AuthorizationRole.GetReverse(description);
		if (i == null) {
			throw new System.ArgumentException("Unknown value " + description);
		}
		return i.IntValue();
	}

	private void SetPrivateData(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Asn1Object obj;
		obj = (Asn1Object)seq.GetObjectAt(0);
		if (obj is DerObjectIdentifier) {
			this.oid = (DerObjectIdentifier)obj;
		}
		else {
			throw new System.ArgumentException("no Oid in CerticateHolderAuthorization");
		}
		obj = (Asn1Object)seq.GetObjectAt(1);
		if (obj is Asn1TaggedObject) {
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(obj, IBerTags.Application, EacTags.DiscretionaryData);
			this.accessRights = Asn1OctetString.GetInstance(tObj.GetBaseUniversal(false, IBerTags.OctetString)).GetOctets()[0];
		}
		else {
			throw new System.ArgumentException("No access rights in CerticateHolderAuthorization");
		}
	}

	/// <summary>create an Iso7816CertificateHolderAuthorization according to the parameters</summary>
	/// <param name="oid">
	/// Object Identifier : specifies the format and the rules for the
	///               evaluatioin of the authorization level.
	/// </param>
	/// <param name="rights">specifies the access rights</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public CertificateHolderAuthorization(DerObjectIdentifier oid, int rights) {
		SetOid(oid);
		SetAccessRights((byte)rights);
	}

	/// <summary>
	/// create an Iso7816CertificateHolderAuthorization according to the <see cref="Asn1TaggedObject"/>
	/// </summary>
	/// <param name="aSpe">the ASN1TaggedObject containing the data</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public CertificateHolderAuthorization(Asn1TaggedObject aSpe) {
		if (aSpe.HasTag(IBerTags.Application, EacTags.CertificateHolderAuthorizationTemplate)) {
			SetPrivateData(Asn1Sequence.GetInstance(aSpe.GetBaseUniversal(false, IBerTags.Sequence)));
		}
		else {
			throw new System.ArgumentException("Unrecognized object in CerticateHolderAuthorization");
		}
	}

	/// <value>containing the access rights</value>
	public virtual int AccessRights {
		get {
			return accessRights & 0xff;
		}
	}

	/// <summary>create an ASN1TaggedObject and set the access rights to "rights"</summary>
	/// <param name="rights">byte containing the rights.</param>
	private void SetAccessRights(byte rights) {
		this.accessRights = rights;
	}

	/// <value>the Object identifier</value>
	public virtual DerObjectIdentifier Oid {
		get {
			return oid;
		}
	}

	/// <summary>set the Object Identifier</summary>
	/// <param name="oid"><see cref="DerObjectIdentifier"/> containing the Object Identifier</param>
	private void SetOid(DerObjectIdentifier oid) {
		this.oid = oid;
	}

	/// <summary>return the Certificate Holder Authorization as an ASN1TaggedObject</summary>
	public override Asn1Object ToAsn1Object() {
		DerSequence seq = new DerSequence(oid, EacTagged.Create(EacTags.DiscretionaryData, new byte[] { accessRights }));
		return EacTagged.Create(EacTags.CertificateHolderAuthorizationTemplate, seq);
	}

	static CertificateHolderAuthorization() {
		id_role_EAC = IEacObjectIdentifiers.bsi_de.Branch("3.1.2.1");
		RightsDecodeMap = new HashMap<object, object>();
		AuthorizationRole = new BidirectionalMap();
		{
			RightsDecodeMap.Put(Integers.ValueOf(Radg4), "RADG4");
			RightsDecodeMap.Put(Integers.ValueOf(Radg3), "RADG3");
			AuthorizationRole.Put(Integers.ValueOf(Cvca), "CVCA");
			AuthorizationRole.Put(Integers.ValueOf(DvDomestic), "DV_DOMESTIC");
			AuthorizationRole.Put(Integers.ValueOf(DvForeign), "DV_FOREIGN");
			AuthorizationRole.Put(Integers.ValueOf(Is), "IS");
		}
	}
}
