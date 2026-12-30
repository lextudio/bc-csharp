namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <code>NoticeReference</code> class, used in
 * <code>CertificatePolicies</code> X509 V3 extensions
 * (in policy qualifiers).
 *
 * <pre>
 *  NoticeReference ::= SEQUENCE {
 *      organization     DisplayText,
 *      noticeNumbers    SEQUENCE OF INTEGER }
 *
 * </pre>
 *
 * @see PolicyQualifierInfo
 * @see PolicyInformation
 */
public partial class NoticeReference : Asn1Encodable {
	private DisplayText organization;

	private Asn1Sequence noticeNumbers;

	private static Asn1EncodableVector ConvertVector(Vector<object> numbers) {
		Asn1EncodableVector av = new Asn1EncodableVector(numbers.Size());
		Enumeration<object> it = numbers.Elements();
		while (it.HasMoreElements()) {
			object o = it.NextElement();
			DerInteger di;
			if (o is BigInteger) {
				di = new DerInteger((BigInteger)o);
			}
			else if (o is int) {
				di = DerInteger.ValueOf(((int?)o).IntValue());
			}
			else {
				throw new System.ArgumentException();
			}
			av.Add(di);
		}
		return av;
	}

	/*
	 * Creates a new <code>NoticeReference</code> instance.
	 *
	 * @param organization a <code>String</code> value
	 * @param numbers a <code>Vector</code> value
	 */
	public NoticeReference(string organization, System.Collections.Generic.IList<System.Object> numbers) : this(organization, ConvertVector(Org.BouncyCastle.Sharpen.NetCollections.From(numbers, (Vector<object>)null))) {
		Vector<object> numbers_ = Org.BouncyCastle.Sharpen.NetCollections.From(numbers, (Vector<object>)null);
	}

	/*
	 * Creates a new <code>NoticeReference</code> instance.
	 *
	 * @param organization a <code>String</code> value
	 * @param noticeNumbers an <code>ASN1EncodableVector</code> value
	 */
	public NoticeReference(string organization, Asn1EncodableVector noticeNumbers) : this(new DisplayText(organization), noticeNumbers) {
	}

	/*
	 * Creates a new <code>NoticeReference</code> instance.
	 *
	 * @param organization displayText
	 * @param noticeNumbers an <code>ASN1EncodableVector</code> value
	 */
	public NoticeReference(DisplayText organization, Asn1EncodableVector noticeNumbers) {
		this.organization = organization;
		this.noticeNumbers = new DerSequence(noticeNumbers);
	}

	/*
	 * Creates a new <code>NoticeReference</code> instance.
	 * <p>Useful for reconstructing a <code>NoticeReference</code>
	 * instance from its encodable/encoded form.
	 *
	 * @param as an <code>ASN1Sequence</code> value obtained from either
	 * calling @{link toASN1Primitive()} for a <code>NoticeReference</code>
	 * instance or from parsing it from a DER-encoded stream.
	 */
	private NoticeReference(Asn1Sequence @as) {
		if (@as.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + @as.Count);
		}
		organization = DisplayText.GetInstance(@as.GetObjectAt(0));
		noticeNumbers = Asn1Sequence.GetInstance(@as.GetObjectAt(1));
	}

	public static NoticeReference GetInstance(object @as) {
		if (@as is NoticeReference) {
			return (NoticeReference)@as;
		}
		else if (@as != null) {
			return new NoticeReference(Asn1Sequence.GetInstance(@as));
		}
		return null;
	}

	public virtual DisplayText Organization {
		get {
			return organization;
		}
	}

	public virtual DerInteger[] GetNoticeNumbers() {
		DerInteger[] tmp = new DerInteger[noticeNumbers.Count];
		for (int i = 0; i != noticeNumbers.Count; i++) {
			tmp[i] = DerInteger.GetInstance(noticeNumbers.GetObjectAt(i));
		}
		return tmp;
	}

	/*
	 * Describe <code>toASN1Object</code> method here.
	 *
	 * @return a <code>ASN1Primitive</code> value
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(organization, noticeNumbers);
	}
}
