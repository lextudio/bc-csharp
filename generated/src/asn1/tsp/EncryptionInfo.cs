namespace Org.BouncyCastle.Asn1.Tsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>Implementation of the EncryptionInfo element defined in RFC 4998:</summary>
/// <remarks>
/// <para>
/// 1988 ASN.1 EncryptionInfo
/// </para><para>
/// EncryptionInfo       ::=     SEQUENCE {
/// encryptionInfoType     OBJECT IDENTIFIER,
/// encryptionInfoValue    ANY DEFINED BY encryptionInfoType
/// }
/// </para><para>
/// 1997-ASN.1 EncryptionInfo
/// </para><para>
/// EncryptionInfo       ::=     SEQUENCE {
/// encryptionInfoType   ENCINFO-TYPE.&amp;id
/// ({SupportedEncryptionAlgorithms}),
/// encryptionInfoValue  ENCINFO-TYPE.&amp;Type
/// ({SupportedEncryptionAlgorithms}{&#064;encryptionInfoType})
/// }
/// </para><para>
/// ENCINFO-TYPE ::= TYPE-IDENTIFIER
/// </para><para>
/// SupportedEncryptionAlgorithms ENCINFO-TYPE ::= {...}</para>
/// </remarks>
public partial class EncryptionInfo : Asn1Encodable {
	/// <summary>The OID for EncryptionInfo type.</summary>
	private DerObjectIdentifier encryptionInfoType;

	/// <summary>The value of EncryptionInfo</summary>
	private Asn1Encodable encryptionInfoValue;

	/// <remarks>Deprecated. Use <see cref="EncryptionInfo.GetInstance"/> instead.</remarks>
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
