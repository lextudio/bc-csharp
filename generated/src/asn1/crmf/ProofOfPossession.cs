namespace Org.BouncyCastle.Asn1.Crmf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

public partial class ProofOfPossession : Asn1Encodable, IAsn1Choice {
	public const int TypeRaVerified = 0;

	public const int TypeSigningKey = 1;

	public const int TypeKeyEncipherment = 2;

	public const int TypeKeyAgreement = 3;

	private int tagNo;

	private Asn1Encodable obj;

	private ProofOfPossession(Asn1TaggedObject tagged) {
		tagNo = tagged.TagNo;
		switch (tagNo) {
		case 0:
			obj = DerNull.Instance;
			break;
		case 1:
			obj = PopoSigningKey.GetInstance(tagged, false);
			break;
		case 2:
		case 3:
			// CHOICE so explicit
			obj = PopoPrivKey.GetInstance(tagged, true);
			break;
		default:
			throw new System.ArgumentException("unknown tag: " + tagNo);
		}
	}

	/// <summary>Creates a ProofOfPossession with type raVerified.</summary>
	public ProofOfPossession() {
		tagNo = TypeRaVerified;
		obj = DerNull.Instance;
	}

	/// <summary>Creates a ProofOfPossession for a signing key.</summary>
	public ProofOfPossession(PopoSigningKey poposk) {
		tagNo = TypeSigningKey;
		obj = poposk;
	}

	/// <summary>Creates a ProofOfPossession for key encipherment or agreement.</summary>
	/// <param name="type">one of TYPE_KEY_ENCIPHERMENT or TYPE_KEY_AGREEMENT</param>
	public ProofOfPossession(int type, PopoPrivKey privkey) {
		tagNo = type;
		obj = privkey;
	}

	public static ProofOfPossession GetInstance(object o) {
		if (o == null || o is ProofOfPossession) {
			return (ProofOfPossession)o;
		}
		if (o is Asn1TaggedObject) {
			return new ProofOfPossession((Asn1TaggedObject)o);
		}
		throw new System.ArgumentException("Invalid object: " + o.GetType().GetName());
	}

	public virtual int Type {
		get {
			return tagNo;
		}
	}

	public virtual Asn1Encodable Object {
		get {
			return obj;
		}
	}

	/// <summary>
	/// <code>
	/// ProofOfPossession ::= CHOICE {
	///                           raVerified        [0] NULL,
	///                           -- used if the RA has already verified that the requester is in
	///                           -- possession of the private key
	///                           signature         [1] POPOSigningKey,
	///                           keyEncipherment   [2] POPOPrivKey,
	///                           keyAgreement      [3] POPOPrivKey }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerTaggedObject(false, tagNo, obj);
	}
}
