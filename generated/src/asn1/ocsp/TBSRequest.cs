namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using Extensions = Org.BouncyCastle.Asn1.X509.Extensions;
using GeneralName = Org.BouncyCastle.Asn1.X509.GeneralName;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using X509Extensions = Org.BouncyCastle.Asn1.X509.X509Extensions;

public partial class TbsRequest : Asn1Encodable {
	private static readonly DerInteger V1 = DerInteger.Zero;

	internal DerInteger version;

	internal GeneralName requestorName;

	internal Asn1Sequence requestList;

	internal Extensions requestExtensions;

	internal bool versionSet;

	/*
	 * @deprecated use method taking Extensions
	 * @param requestorName
	 * @param requestList
	 * @param requestExtensions
	 */
	public TbsRequest(GeneralName requestorName, Asn1Sequence requestList, X509Extensions requestExtensions) {
		this.version = V1;
		this.requestorName = requestorName;
		this.requestList = requestList;
		this.requestExtensions = Extensions.GetInstance(requestExtensions);
	}

	public TbsRequest(GeneralName requestorName, Asn1Sequence requestList, Extensions requestExtensions) {
		this.version = V1;
		this.requestorName = requestorName;
		this.requestList = requestList;
		this.requestExtensions = requestExtensions;
	}

	private TbsRequest(Asn1Sequence seq) {
		int index = 0;
		if (seq.Count < 1) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		if (seq.GetObjectAt(0) is Asn1TaggedObject) {
			Asn1TaggedObject o = (Asn1TaggedObject)seq.GetObjectAt(0);
			if (o.TagNo == 0) {
				versionSet = true;
				version = DerInteger.GetInstance((Asn1TaggedObject)seq.GetObjectAt(0), true);
				index++;
			}
			else {
				version = V1;
			}
		}
		else {
			version = V1;
		}
		if (seq.Count < index + 1) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		if (seq.GetObjectAt(index) is Asn1TaggedObject) {
			requestorName = GeneralName.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.CONTEXT_SPECIFIC, 1), true);
		}
		if (seq.Count < index + 1) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		requestList = Asn1Sequence.GetInstance(seq.GetObjectAt(index++));
		if (seq.Count > index) {
			requestExtensions = Extensions.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(index++), IBerTags.CONTEXT_SPECIFIC, 2), true);
		}
		if (seq.Count != index) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	public static TbsRequest GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static TbsRequest GetInstance(object obj) {
		if (obj is TbsRequest) {
			return (TbsRequest)obj;
		}
		else if (obj != null) {
			return new TbsRequest(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual GeneralName RequestorName {
		get {
			return requestorName;
		}
	}

	public virtual Asn1Sequence RequestList {
		get {
			return requestList;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.X509.X509Extensions RequestExtensions {
		get {
			return global::Org.BouncyCastle.Asn1.X509.X509Extensions.GetInstance(requestExtensions);
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <pre>
	 * TBSRequest      ::=     SEQUENCE {
	 *     version             [0]     EXPLICIT Version DEFAULT v1,
	 *     requestorName       [1]     EXPLICIT GeneralName OPTIONAL,
	 *     requestList                 SEQUENCE OF Request,
	 *     requestExtensions   [2]     EXPLICIT Extensions OPTIONAL }
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		//
		// if default don't include - unless explicitly provided. Not strictly correct
		// but required for some requests
		//
		if (!version.Equals(V1) || versionSet) {
			v.Add(new DerTaggedObject(true, 0, version));
		}
		if (requestorName != null) {
			v.Add(new DerTaggedObject(true, 1, requestorName));
		}
		v.Add(requestList);
		if (requestExtensions != null) {
			v.Add(new DerTaggedObject(true, 2, requestExtensions));
		}
		return new DerSequence(v);
	}
}
