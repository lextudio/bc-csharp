namespace Org.BouncyCastle.Asn1.Esf;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DisplayText = Org.BouncyCastle.Asn1.X509.DisplayText;
using IAsn1String = Org.BouncyCastle.Asn1.IAsn1String;
using NoticeReference = Org.BouncyCastle.Asn1.X509.NoticeReference;

public partial class SPUserNotice : Asn1Encodable {
	private NoticeReference noticeRef;

	private DisplayText explicitText;

	public static SPUserNotice GetInstance(object obj) {
		if (obj is SPUserNotice) {
			return (SPUserNotice)obj;
		}
		else if (obj != null) {
			return new SPUserNotice(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private SPUserNotice(Asn1Sequence seq) {
		// noticeRef NoticeReference OPTIONAL, then explicitText DisplayText OPTIONAL
		int count = seq.Count;
		int pos = 0;
		if (pos < count && (seq.GetObjectAt(pos) is NoticeReference || seq.GetObjectAt(pos) is Asn1Sequence)) {
			noticeRef = NoticeReference.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos < count && (seq.GetObjectAt(pos) is DisplayText || seq.GetObjectAt(pos) is IAsn1String)) {
			explicitText = DisplayText.GetInstance(seq.GetObjectAt(pos++));
		}
		if (pos != count) {
			throw new System.ArgumentException("unexpected element at position " + pos);
		}
	}

	public SPUserNotice(NoticeReference noticeRef, DisplayText explicitText) {
		this.noticeRef = noticeRef;
		this.explicitText = explicitText;
	}

	public virtual NoticeReference NoticeRef {
		get {
			return noticeRef;
		}
	}

	public virtual DisplayText ExplicitText {
		get {
			return explicitText;
		}
	}

	/// <summary>
	/// <code>
	/// SPUserNotice ::= SEQUENCE {
	///     noticeRef NoticeReference OPTIONAL,
	///     explicitText DisplayText OPTIONAL }
	/// </code>
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		if (noticeRef != null) {
			v.Add(noticeRef);
		}
		if (explicitText != null) {
			v.Add(explicitText);
		}
		return new DerSequence(v);
	}
}
