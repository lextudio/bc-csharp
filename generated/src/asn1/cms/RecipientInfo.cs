namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IAsn1Choice = Org.BouncyCastle.Asn1.IAsn1Choice;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <p>
 * <pre>
 * RecipientInfo ::= CHOICE {
 *     ktri      KeyTransRecipientInfo,
 *     kari  [1] KeyAgreeRecipientInfo,
 *     kekri [2] KEKRecipientInfo,
 *     pwri  [3] PasswordRecipientInfo,
 *     ori   [4] OtherRecipientInfo }
 * </pre>
 */
public partial class RecipientInfo : Asn1Encodable, IAsn1Choice {
	internal Asn1Encodable info;

	public RecipientInfo(KeyTransRecipientInfo info) {
		this.info = info;
	}

	public RecipientInfo(KeyAgreeRecipientInfo info) {
		this.info = new DerTaggedObject(false, 1, info);
	}

	public RecipientInfo(KekRecipientInfo info) {
		this.info = new DerTaggedObject(false, 2, info);
	}

	public RecipientInfo(PasswordRecipientInfo info) {
		this.info = new DerTaggedObject(false, 3, info);
	}

	public RecipientInfo(OtherRecipientInfo info) {
		this.info = new DerTaggedObject(false, 4, info);
	}

	public RecipientInfo(Asn1Object info) {
		this.info = info;
	}

	/*
	 * Return a RecipientInfo object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link RecipientInfo} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with RecipientInfo structure inside
	 * <li> {@link org.bouncycastle.asn1.ASN1TaggedObject#getInstance(java.lang.Object) ASN1TaggedObject} input formats with RecipientInfo structure inside
	 * </ul>
	 *
	 * @param o the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static RecipientInfo GetInstance(object o) {
		if (o == null || o is RecipientInfo) {
			return (RecipientInfo)o;
		}
		else if (o is Asn1Sequence) {
			return new RecipientInfo((Asn1Sequence)o);
		}
		else if (o is Asn1TaggedObject) {
			return new RecipientInfo((Asn1TaggedObject)o);
		}
		throw new System.ArgumentException("unknown object in factory: " + o.GetType().GetName());
	}

	/* @deprecated Will be removed */
	public virtual DerInteger Version {
		get {
			if (!(info is Asn1TaggedObject)) {
				return KeyTransRecipientInfo.GetInstance(info).Version;
			}
			Asn1TaggedObject tagged = (Asn1TaggedObject)info;
			if (tagged.HasContextTag()) {
				switch (tagged.TagNo) {
				case 1:
					return KeyAgreeRecipientInfo.GetInstance(tagged, false).Version;
				case 2:
					return GetKEKInfo(tagged).Version;
				case 3:
					return PasswordRecipientInfo.GetInstance(tagged, false).Version;
				case 4:
					return DerInteger.Zero;
					// no syntax version for OtherRecipientInfo
				}
			}
			throw new System.InvalidOperationException("unknown tag");
		}
	}

	public virtual bool IsTagged {
		get {
			return info is Asn1TaggedObject;
		}
	}

	public virtual Asn1Encodable Info {
		get {
			if (!(info is Asn1TaggedObject)) {
				return KeyTransRecipientInfo.GetInstance(info);
			}
			Asn1TaggedObject tagged = (Asn1TaggedObject)info;
			if (tagged.HasContextTag()) {
				switch (tagged.TagNo) {
				case 1:
					return KeyAgreeRecipientInfo.GetInstance(tagged, false);
				case 2:
					return GetKEKInfo(tagged);
				case 3:
					return PasswordRecipientInfo.GetInstance(tagged, false);
				case 4:
					return OtherRecipientInfo.GetInstance(tagged, false);
				}
			}
			throw new System.InvalidOperationException("unknown tag");
		}
	}

	private KekRecipientInfo GetKEKInfo(Asn1TaggedObject o) {
		// For compatibility with erroneous version, we don't always pass 'false' here
		bool declaredExplicit = o.IsExplicit();
		return KekRecipientInfo.GetInstance(o, declaredExplicit);
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return info.ToAsn1Object();
	}

	internal virtual bool IsKeyTransV0() {
		if (info is Asn1TaggedObject) {
			return false;
		}
		KeyTransRecipientInfo ktri = KeyTransRecipientInfo.GetInstance(info);
		return ktri.Version.HasValue(0);
	}

	internal virtual bool IsPasswordOrOther() {
		if (info is Asn1TaggedObject) {
			Asn1TaggedObject tagged = (Asn1TaggedObject)info;
			if (tagged.HasContextTag()) {
				switch (tagged.TagNo) {
				case 3:
				case 4:
					return true;
				}
			}
		}
		return false;
	}
}
