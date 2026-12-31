namespace Org.BouncyCastle.Asn1.Ocsp;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Null = Org.BouncyCastle.Asn1.Asn1Null;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1Utilities = Org.BouncyCastle.Asn1.Asn1Utilities;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

public partial class CertStatus : Asn1Encodable, IAsn1Choice {
	private int tagNo;

	private Asn1Encodable value;

	/// <summary>create a CertStatus object with a tag of zero.</summary>
	public CertStatus() {
		tagNo = 0;
		value = DerNull.Instance;
	}

	public CertStatus(RevokedInfo info) {
		tagNo = 1;
		value = info;
	}

	public CertStatus(int tagNo, Asn1Encodable value) {
		this.tagNo = tagNo;
		this.value = value;
	}

	private CertStatus(Asn1TaggedObject choice) {
		int tagNo = choice.TagNo;
		switch (tagNo) {
		case 0:
			value = Asn1Null.GetInstance(choice, false);
			break;
		case 1:
			value = RevokedInfo.GetInstance(choice, false);
			break;
		case 2:
			// UnknownInfo ::= NULL
			value = Asn1Null.GetInstance(choice, false);
			break;
		default:
			throw new System.ArgumentException("Unknown tag encountered: " + Asn1Utilities.GetTagText(choice));
		}
		this.tagNo = tagNo;
	}

	public static CertStatus GetInstance(object obj) {
		if (obj == null || obj is CertStatus) {
			return (CertStatus)obj;
		}
		else if (obj is Asn1TaggedObject) {
			return new CertStatus((Asn1TaggedObject)obj);
		}
		throw new System.ArgumentException("unknown object in factory: " + obj.GetType().GetName());
	}

	public static CertStatus GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(obj.ExplicitBaseTagged);
		// must be explicitly tagged
	}

	public virtual int TagNo {
		get {
			return tagNo;
		}
	}

	public virtual Asn1Encodable Status {
		get {
			return value;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  CertStatus ::= CHOICE {
	///                  good        [0]     IMPLICIT NULL,
	///                  revoked     [1]     IMPLICIT RevokedInfo,
	///                  unknown     [2]     IMPLICIT UnknownInfo }
	///
	/// UnknownInfo ::= NULL
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerTaggedObject(false, tagNo, value);
	}
}
