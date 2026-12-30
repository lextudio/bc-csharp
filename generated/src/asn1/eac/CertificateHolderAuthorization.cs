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

/*
 * an Iso7816CertificateHolderAuthorization structure.
 * <pre>
 *  Certificate Holder Authorization ::= SEQUENCE {
 *      // specifies the format and the rules for the evaluation of the authorization
 *      // level
 *      ASN1ObjectIdentifier        oid,
 *      // access rights
 *      ASN1TaggedObject            accessRights,
 *  }
 * </pre>
 */
public partial class CertificateHolderAuthorization : Asn1Encodable {
	public static readonly DerObjectIdentifier id_role_EAC;

	public const int CVCA = 0xC0;

	public const int DV_DOMESTIC = 0x80;

	public const int DV_FOREIGN = 0x40;

	public const int IS = 0;

	public const int RADG4 = 0x02;

	//Read Access to DG4 (Iris)
	public const int RADG3 = 0x01;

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
			Asn1TaggedObject tObj = Asn1TaggedObject.GetInstance(obj, IBerTags.APPLICATION, EacTags.DISCRETIONARY_DATA);
			this.accessRights = Asn1OctetString.GetInstance(tObj.GetBaseUniversal(false, IBerTags.OCTET_STRING)).GetOctets()[0];
		}
		else {
			throw new System.ArgumentException("No access rights in CerticateHolderAuthorization");
		}
	}

	/*
	 * create an Iso7816CertificateHolderAuthorization according to the parameters
	 *
	 * @param oid    Object Identifier : specifies the format and the rules for the
	 *               evaluatioin of the authorization level.
	 * @param rights specifies the access rights
	 * @throws IOException
	 */
	public CertificateHolderAuthorization(DerObjectIdentifier oid, int rights) {
		SetOid(oid);
		SetAccessRights((byte)rights);
	}

	/*
	 * create an Iso7816CertificateHolderAuthorization according to the {@link ASN1TaggedObject}
	 *
	 * @param aSpe the ASN1TaggedObject containing the data
	 * @throws IOException
	 */
	public CertificateHolderAuthorization(Asn1TaggedObject aSpe) {
		if (aSpe.HasTag(IBerTags.APPLICATION, EacTags.CERTIFICATE_HOLDER_AUTHORIZATION_TEMPLATE)) {
			SetPrivateData(Asn1Sequence.GetInstance(aSpe.GetBaseUniversal(false, IBerTags.SEQUENCE)));
		}
		else {
			throw new System.ArgumentException("Unrecognized object in CerticateHolderAuthorization");
		}
	}

	/*
	 * @return containing the access rights
	 */
	public virtual int GetAccessRights() {
		return accessRights & 0xff;
	}

	/*
	 * create an ASN1TaggedObject and set the access rights to "rights"
	 *
	 * @param rights byte containing the rights.
	 */
	private void SetAccessRights(byte rights) {
		this.accessRights = rights;
	}

	/*
	 * @return the Object identifier
	 */
	public virtual DerObjectIdentifier GetOid() {
		return oid;
	}

	/*
	 * set the Object Identifier
	 *
	 * @param oid {@link ASN1ObjectIdentifier} containing the Object Identifier
	 */
	private void SetOid(DerObjectIdentifier oid) {
		this.oid = oid;
	}

	/*
	 * return the Certificate Holder Authorization as an ASN1TaggedObject
	 */
	public override Asn1Object ToAsn1Object() {
		DerSequence seq = new DerSequence(oid, EacTagged.Create(EacTags.DISCRETIONARY_DATA, new byte[] { accessRights }));
		return EacTagged.Create(EacTags.CERTIFICATE_HOLDER_AUTHORIZATION_TEMPLATE, seq);
	}

	static CertificateHolderAuthorization() {
		id_role_EAC = EacObjectIdentifiers.bsi_de.Branch("3.1.2.1");
		RightsDecodeMap = new HashMap<object, object>();
		AuthorizationRole = new BidirectionalMap();
		{
			RightsDecodeMap.Put(Integers.ValueOf(RADG4), "RADG4");
			RightsDecodeMap.Put(Integers.ValueOf(RADG3), "RADG3");
			AuthorizationRole.Put(Integers.ValueOf(CVCA), "CVCA");
			AuthorizationRole.Put(Integers.ValueOf(DV_DOMESTIC), "DV_DOMESTIC");
			AuthorizationRole.Put(Integers.ValueOf(DV_FOREIGN), "DV_FOREIGN");
			AuthorizationRole.Put(Integers.ValueOf(IS), "IS");
		}
	}
}
