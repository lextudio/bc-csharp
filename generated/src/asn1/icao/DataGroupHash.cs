namespace Org.BouncyCastle.Asn1.Icao;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The DataGroupHash object.</summary>
/// <remarks>
/// <code>
/// DataGroupHash  ::=  SEQUENCE {
///      dataGroupNumber         DataGroupNumber,
///      dataGroupHashValue     OCTET STRING }
///
/// DataGroupNumber ::= INTEGER {
///         dataGroup1    (1),
///         dataGroup1    (2),
///         dataGroup1    (3),
///         dataGroup1    (4),
///         dataGroup1    (5),
///         dataGroup1    (6),
///         dataGroup1    (7),
///         dataGroup1    (8),
///         dataGroup1    (9),
///         dataGroup1    (10),
///         dataGroup1    (11),
///         dataGroup1    (12),
///         dataGroup1    (13),
///         dataGroup1    (14),
///         dataGroup1    (15),
///         dataGroup1    (16) }
/// </code>
/// </remarks>
public partial class DataGroupHash : Asn1Encodable {
	internal DerInteger dataGroupNumber;

	internal Asn1OctetString dataGroupHashValue;

	public static DataGroupHash GetInstance(object obj) {
		if (obj is DataGroupHash) {
			return (DataGroupHash)obj;
		}
		else if (obj != null) {
			return new DataGroupHash(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private DataGroupHash(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		dataGroupNumber = DerInteger.GetInstance(seq.GetObjectAt(0));
		dataGroupHashValue = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	public DataGroupHash(int dataGroupNumber, Asn1OctetString dataGroupHashValue) {
		this.dataGroupNumber = DerInteger.ValueOf(dataGroupNumber);
		this.dataGroupHashValue = dataGroupHashValue;
	}

	public virtual int DataGroupNumber {
		get {
			return dataGroupNumber.IntValueExact;
		}
	}

	public virtual Asn1OctetString DataGroupHashValue {
		get {
			return dataGroupHashValue;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(dataGroupNumber, dataGroupHashValue);
	}
}
