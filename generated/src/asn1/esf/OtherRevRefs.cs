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
/// OtherRevRefs ::= SEQUENCE {
///   otherRevRefType OtherRevRefType,
///   otherRevRefs ANY DEFINED BY otherRevRefType
/// }
///
/// OtherRevRefType ::= OBJECT IDENTIFIER
/// </code>
/// </summary>
public partial class OtherRevRefs : Asn1Encodable {
	private DerObjectIdentifier otherRevRefType;

	private Asn1Encodable otherRevRefs;

	public static OtherRevRefs GetInstance(object obj) {
		if (obj is OtherRevRefs) {
			return (OtherRevRefs)obj;
		}
		else if (obj != null) {
			return new OtherRevRefs(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private OtherRevRefs(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.otherRevRefType = new DerObjectIdentifier(((DerObjectIdentifier)seq.GetObjectAt(0)).Id);
		try {
			this.otherRevRefs = Asn1Object.FromByteArray(seq.GetObjectAt(1).ToAsn1Object().GetEncoded(IAsn1Encoding.Der));
		}
		catch (System.IO.IOException e) {
			throw new System.InvalidOperationException();
		}
	}

	public OtherRevRefs(DerObjectIdentifier otherRevRefType, Asn1Encodable otherRevRefs) {
		this.otherRevRefType = otherRevRefType;
		this.otherRevRefs = otherRevRefs;
	}

	public virtual DerObjectIdentifier OtherRevRefType {
		get {
			return this.otherRevRefType;
		}
	}

	public virtual Asn1Encodable GetOtherRevRefs() {
		return this.otherRevRefs;
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(otherRevRefType, otherRevRefs);
	}
}
