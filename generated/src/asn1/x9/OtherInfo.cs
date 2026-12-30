namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/*
 * ASN.1 def for Diffie-Hellman key exchange OtherInfo structure. See
 * RFC 2631, or X9.42, for further details.
 * <pre>
 *  OtherInfo ::= SEQUENCE {
 *      keyInfo KeySpecificInfo,
 *      partyAInfo [0] OCTET STRING OPTIONAL,
 *      suppPubInfo [2] OCTET STRING
 *  }
 * </pre>
 */
public partial class OtherInfo : Asn1Encodable {
	/*
	 * Return a OtherInfo object from the passed in object.
	 *
	 * @param obj an object for conversion or a byte[].
	 * @return a OtherInfo
	 */
	public static OtherInfo GetInstance(object obj) {
		if (obj is OtherInfo) {
			return (OtherInfo)obj;
		}
		else if (obj != null) {
			return new OtherInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static OtherInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new OtherInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static OtherInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new OtherInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private readonly KeySpecificInfo keyInfo;

	private readonly Asn1OctetString partyAInfo;

	private readonly Asn1OctetString suppPubInfo;

	private OtherInfo(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 2 || count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.keyInfo = KeySpecificInfo.GetInstance(seq.GetObjectAt(pos++));
		// partyAInfo [0] OCTET STRING OPTIONAL
		Asn1OctetString partyAInfo = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				partyAInfo = Asn1OctetString.GetTagged(tag0, true);
			}
		}
		this.partyAInfo = partyAInfo;
		Asn1TaggedObject tag2 = Asn1TaggedObject.GetContextInstance(seq.GetObjectAt(pos++), 2);
		this.suppPubInfo = Asn1OctetString.GetTagged(tag2, true);
		if (pos != count) {
			throw new System.ArgumentException("Unexpected elements in sequence");
		}
	}

	public OtherInfo(KeySpecificInfo keyInfo, Asn1OctetString partyAInfo, Asn1OctetString suppPubInfo) {
		if (keyInfo == null) {
			throw new System.ArgumentNullException(null, "'keyInfo' cannot be null");
		}
		if (suppPubInfo == null) {
			throw new System.ArgumentNullException(null, "'suppPubInfo' cannot be null");
		}
		this.keyInfo = keyInfo;
		this.partyAInfo = partyAInfo;
		this.suppPubInfo = suppPubInfo;
	}

	/*
	 * Return the key specific info for the KEK/CEK.
	 *
	 * @return the key specific info.
	 */
	public virtual KeySpecificInfo KeyInfo {
		get {
			return keyInfo;
		}
	}

	/*
	 * PartyA info for key deriviation.
	 *
	 * @return PartyA info.
	 */
	public virtual Asn1OctetString PartyAInfo {
		get {
			return partyAInfo;
		}
	}

	/*
	 * The length of the KEK to be generated as a 4 byte big endian.
	 *
	 * @return KEK length as a 4 byte big endian in an octet string.
	 */
	public virtual Asn1OctetString SuppPubInfo {
		get {
			return suppPubInfo;
		}
	}

	/*
	 * Return an ASN.1 primitive representation of this object.
	 *
	 * @return a DERSequence containing the OtherInfo values.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(keyInfo);
		if (partyAInfo != null) {
			v.Add(new DerTaggedObject(0, partyAInfo));
		}
		v.Add(new DerTaggedObject(2, suppPubInfo));
		return new DerSequence(v);
	}
}
