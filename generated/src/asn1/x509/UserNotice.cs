namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <c>UserNotice</c> class, used in
/// <c>CertificatePolicies</c> X509 extensions (in policy
/// qualifiers).
/// </summary>
/// <seealso cref="PolicyQualifierID"/>
/// <seealso cref="PolicyInformation"/>
/// <remarks>
/// <code>
/// UserNotice ::= SEQUENCE {
///      noticeRef        NoticeReference OPTIONAL,
///      explicitText     DisplayText OPTIONAL}
/// </code>
/// </remarks>
public partial class UserNotice : Asn1Encodable {
	private readonly NoticeReference noticeRef;

	private readonly DisplayText explicitText;

	/// <summary>Creates a new <c>UserNotice</c> instance.</summary>
	/// <param name="noticeRef">a <c>NoticeReference</c> value</param>
	/// <param name="explicitText">a <c>DisplayText</c> value</param>
	public UserNotice(NoticeReference noticeRef, DisplayText explicitText) {
		this.noticeRef = noticeRef;
		this.explicitText = explicitText;
	}

	/// <summary>Creates a new <c>UserNotice</c> instance.</summary>
	/// <param name="noticeRef">a <c>NoticeReference</c> value</param>
	/// <param name="str">the explicitText field as a String.</param>
	public UserNotice(NoticeReference noticeRef, string str) : this(noticeRef, new DisplayText(str)) {
	}

	/// <summary>Creates a new <c>UserNotice</c> instance.</summary>
	/// <param name="as">
	/// an <c>ASN1Sequence</c> value obtained from either
	/// calling @{link toASN1Primitive()} for a <c>UserNotice</c>
	/// instance or from parsing it from a DER-encoded stream.
	/// </param>
	/// <remarks>
	/// Useful from reconstructing a <c>UserNotice</c> instance
	/// from its encodable/encoded form.
	/// </remarks>
	private UserNotice(Asn1Sequence @as) {
		if (@as.Count == 2) {
			noticeRef = NoticeReference.GetInstance(@as.GetObjectAt(0));
			explicitText = DisplayText.GetInstance(@as.GetObjectAt(1));
		}
		else if (@as.Count == 1) {
			if (@as.GetObjectAt(0).ToAsn1Object() is Asn1Sequence) {
				noticeRef = NoticeReference.GetInstance(@as.GetObjectAt(0));
				explicitText = null;
			}
			else {
				explicitText = DisplayText.GetInstance(@as.GetObjectAt(0));
				noticeRef = null;
			}
		}
		else if (@as.Count == 0) {
			noticeRef = null;
			explicitText = null;
		}
		else {
			throw new System.ArgumentException("Bad sequence size: " + @as.Count);
		}
	}

	public static UserNotice GetInstance(object obj) {
		if (obj is UserNotice) {
			return (UserNotice)obj;
		}
		if (obj != null) {
			return new UserNotice(Asn1Sequence.GetInstance(obj));
		}
		return null;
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

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector av = new Asn1EncodableVector(2);
		if (noticeRef != null) {
			av.Add(noticeRef);
		}
		if (explicitText != null) {
			av.Add(explicitText);
		}
		return new DerSequence(av);
	}
}
