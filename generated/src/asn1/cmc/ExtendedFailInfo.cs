namespace Org.BouncyCastle.Asn1.Cmc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// ExtendedFailInfo ::= SEQUENCE {
/// failInfoOID            OBJECT IDENTIFIER,
/// failInfoValue          ANY DEFINED BY failInfoOID
/// }
/// </summary>
public partial class ExtendedFailInfo : Asn1Encodable {
	private readonly DerObjectIdentifier failInfoOID;

	private readonly Asn1Encodable failInfoValue;

	public ExtendedFailInfo(DerObjectIdentifier failInfoOID, Asn1Encodable failInfoValue) {
		this.failInfoOID = failInfoOID;
		this.failInfoValue = failInfoValue;
	}

	private ExtendedFailInfo(Asn1Sequence s) {
		if (s.Count != 2) {
			throw new System.ArgumentException("Sequence must be 2 elements.");
		}
		failInfoOID = DerObjectIdentifier.GetInstance(s.GetObjectAt(0));
		failInfoValue = s.GetObjectAt(1);
	}

	public static ExtendedFailInfo GetInstance(object obj) {
		if (obj is ExtendedFailInfo) {
			return (ExtendedFailInfo)obj;
		}
		if (obj is Asn1Encodable) {
			Asn1Encodable asn1Value = ((Asn1Encodable)obj).ToAsn1Object();
			if (asn1Value is Asn1Sequence) {
				return new ExtendedFailInfo((Asn1Sequence)asn1Value);
			}
		}
		else if (obj is byte[]) {
			return GetInstance(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(failInfoOID, failInfoValue);
	}

	public virtual DerObjectIdentifier FailInfoOID {
		get {
			return failInfoOID;
		}
	}

	public virtual Asn1Encodable FailInfoValue {
		get {
			return failInfoValue;
		}
	}
}
