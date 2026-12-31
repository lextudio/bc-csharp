namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;

/// <summary>
/// <code>
/// OtherRevVals ::= SEQUENCE {
///    otherRevValType OtherRevValType,
///    otherRevVals ANY DEFINED BY OtherRevValType
/// }
///
/// OtherRevValType ::= OBJECT IDENTIFIER
/// </code>
/// </summary>
public partial class OtherRevVals : Asn1Encodable {
	private DerObjectIdentifier otherRevValType;

	private Asn1Encodable otherRevVals;

	public static OtherRevVals GetInstance(object obj) {
		if (obj is OtherRevVals) {
			return (OtherRevVals)obj;
		}
		if (obj != null) {
			return new OtherRevVals(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private OtherRevVals(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.otherRevValType = (DerObjectIdentifier)seq.GetObjectAt(0);
		try {
			this.otherRevVals = Asn1Object.FromByteArray(seq.GetObjectAt(1).ToAsn1Object().GetEncoded(IAsn1Encoding.Der));
		}
		catch (System.IO.IOException e) {
			throw new System.InvalidOperationException();
		}
	}

	public OtherRevVals(DerObjectIdentifier otherRevValType, Asn1Encodable otherRevVals) {
		this.otherRevValType = otherRevValType;
		this.otherRevVals = otherRevVals;
	}

	public virtual DerObjectIdentifier OtherRevValType {
		get {
			return this.otherRevValType;
		}
	}

	public virtual Asn1Encodable GetOtherRevVals() {
		return this.otherRevVals;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(otherRevValType, otherRevVals);
	}
}
