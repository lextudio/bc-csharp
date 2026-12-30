namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Implementation of the EncryptionInfo element defined in RFC 4998:
 * <p>
 * 1988 ASN.1 EncryptionInfo
 * <p>
 * EncryptionInfo       ::=     SEQUENCE {
 * encryptionInfoType     OBJECT IDENTIFIER,
 * encryptionInfoValue    ANY DEFINED BY encryptionInfoType
 * }
 * <p>
 * 1997-ASN.1 EncryptionInfo
 * <p>
 * EncryptionInfo       ::=     SEQUENCE {
 * encryptionInfoType   ENCINFO-TYPE.&amp;id
 * ({SupportedEncryptionAlgorithms}),
 * encryptionInfoValue  ENCINFO-TYPE.&amp;Type
 * ({SupportedEncryptionAlgorithms}{&#064;encryptionInfoType})
 * }
 * <p>
 * ENCINFO-TYPE ::= TYPE-IDENTIFIER
 * <p>
 * SupportedEncryptionAlgorithms ENCINFO-TYPE ::= {...}
 */
public partial class EncryptionInfo : Asn1Encodable {
	/*
	 * The OID for EncryptionInfo type.
	 */
	private DerObjectIdentifier encryptionInfoType;

	/*
	 * The value of EncryptionInfo
	 */
	private Asn1Encodable encryptionInfoValue;

	/*
	 * @deprecated Use {@link EncryptionInfo#getInstance(Object)} instead.
	 */
	public static EncryptionInfo GetInstance(Asn1Encodable obj) {
		return GetInstance((object)obj);
	}

	public static EncryptionInfo GetInstance(object obj) {
		if (obj is EncryptionInfo) {
			return (EncryptionInfo)obj;
		}
		else if (obj != null) {
			return new EncryptionInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static EncryptionInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance((object)Asn1Sequence.GetInstance(obj, @explicit));
	}

	private EncryptionInfo(Asn1Sequence sequence) {
		if (sequence.Count != 2) {
			throw new System.ArgumentException("wrong sequence size in constructor: " + sequence.Count);
		}
		this.encryptionInfoType = DerObjectIdentifier.GetInstance(sequence.GetObjectAt(0));
		this.encryptionInfoValue = sequence.GetObjectAt(1);
	}

	public EncryptionInfo(DerObjectIdentifier encryptionInfoType, Asn1Encodable encryptionInfoValue) {
		this.encryptionInfoType = encryptionInfoType;
		this.encryptionInfoValue = encryptionInfoValue;
	}

	public virtual DerObjectIdentifier EncryptionInfoType {
		get {
			return encryptionInfoType;
		}
	}

	public virtual Asn1Encodable EncryptionInfoValue {
		get {
			return encryptionInfoValue;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DLSequence(encryptionInfoType, encryptionInfoValue);
	}
}
