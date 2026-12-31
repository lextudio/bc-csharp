namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;

/// <summary>
/// <see href="https://tools.ietf.org/html/rfc5940">RFC 5940</see>:
/// Additional Cryptographic Message Syntax (CMS) Revocation Information Choices.
/// </summary>
/// <remarks>
/// <code>
/// SCVPReqRes ::= SEQUENCE {
///     request  [0] EXPLICIT ContentInfo OPTIONAL,
///     response     ContentInfo }
/// </code>
/// </remarks>
public partial class ScvpReqRes : Asn1Encodable {
	private readonly ContentInfo request;

	private readonly ContentInfo response;

	/// <summary>Return a SCVPReqRes object from the given object.</summary>
	/// <param name="obj">the object we want converted.</param>
	/// <remarks>
	/// <para>
	/// Accepted inputs:
	/// </para><list type="bullet">
	/// <item><description> null → null
	/// </description></item><item><description> <see cref="ScvpReqRes"/> object
	/// </description></item><item><description> <see cref="Asn1Sequence.GetInstance">ASN1Sequence</see> input formats with SCVPReqRes structure inside
	/// </description></item></list><para>Throws <c>IllegalArgumentException</c> if the object cannot be converted.</para>
	/// </remarks>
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

	/// <returns>the ASN.1 primitive representation.</returns>
	public override Asn1Object ToAsn1Object() {
		if (request == null) {
			return new DerSequence(response);
		}
		return new DerSequence(new DerTaggedObject(true, 0, request), response);
	}
}
