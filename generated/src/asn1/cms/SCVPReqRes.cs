namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/*
 * <a href="https://tools.ietf.org/html/rfc5940">RFC 5940</a>:
 * Additional Cryptographic Message Syntax (CMS) Revocation Information Choices.
 * <p>
 * <pre>
 * SCVPReqRes ::= SEQUENCE {
 *     request  [0] EXPLICIT ContentInfo OPTIONAL,
 *     response     ContentInfo }
 * </pre>
 */
public partial class ScvpReqRes : Asn1Encodable {
	private readonly ContentInfo request;

	private readonly ContentInfo response;

	/*
	 * Return a SCVPReqRes object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link SCVPReqRes} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with SCVPReqRes structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static ScvpReqRes GetInstance(object obj) {
		if (obj is ScvpReqRes) {
			return (ScvpReqRes)obj;
		}
		else if (obj != null) {
			return new ScvpReqRes(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static ScvpReqRes GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ScvpReqRes(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static ScvpReqRes GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new ScvpReqRes(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private ScvpReqRes(Asn1Sequence seq) {
		int count = seq.Count;
		int pos = 0;
		if (count < 1 || count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		// request [0] EXPLICIT ContentInfo OPTIONAL
		ContentInfo request = null;
		if (pos < count) {
			Asn1TaggedObject tag0 = Asn1TaggedObject.GetContextOptional(seq.GetObjectAt(pos), 0);
			if (tag0 != null) {
				pos++;
				request = ContentInfo.GetTagged(tag0, true);
			}
		}
		this.request = request;
		this.response = ContentInfo.GetInstance(seq.GetObjectAt(pos++));
		if (pos != count) {
			throw new System.ArgumentException("Unexpected elements in sequence");
		}
	}

	public ScvpReqRes(ContentInfo response) : this(null, response) {
	}

	public ScvpReqRes(ContentInfo request, ContentInfo response) {
		if (response == null) {
			throw new System.ArgumentNullException(null, "'response' cannot be null");
		}
		this.request = request;
		this.response = response;
	}

	public virtual ContentInfo Request {
		get {
			return request;
		}
	}

	public virtual ContentInfo Response {
		get {
			return response;
		}
	}

	/*
	 * @return  the ASN.1 primitive representation.
	 */
	public override Asn1Object ToAsn1Object() {
		if (request == null) {
			return new DerSequence(response);
		}
		return new DerSequence(new DerTaggedObject(true, 0, request), response);
	}
}
