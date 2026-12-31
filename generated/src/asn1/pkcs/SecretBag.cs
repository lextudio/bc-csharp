namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// RFC 7292 - SecretBag carrier for arbitrary secret values stored in a
/// PKCS#12 SafeBag of type <c>secretBag</c> (<see cref="IPkcsObjectIdentifiers.SecretBag"/>).
/// </summary>
/// <remarks>
/// <code>
///   SecretBag ::= SEQUENCE {
///       secretTypeId BAG-TYPE.&amp;id ({SecretTypes}),
///       secretValue  [0] EXPLICIT BAG-TYPE.&amp;Type ({SecretTypes}{&#64;secretTypeId})
///   }
/// </code>
/// </remarks>
public partial class SecretBag : Asn1Encodable {
	private DerObjectIdentifier secretTypeId;

	private Asn1Encodable secretValue;

	private SecretBag(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.secretTypeId = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.secretValue = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0).ExplicitBaseObject;
	}

	public SecretBag(DerObjectIdentifier secretTypeId, Asn1Encodable secretValue) {
		this.secretTypeId = secretTypeId;
		this.secretValue = secretValue;
	}

	public static SecretBag GetInstance(object o) {
		if (o is SecretBag) {
			return (SecretBag)o;
		}
		else if (o != null) {
			return new SecretBag(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual DerObjectIdentifier SecretTypeId {
		get {
			return secretTypeId;
		}
	}

	public virtual Asn1Encodable SecretValue {
		get {
			return secretValue;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(secretTypeId, new DerTaggedObject(0, secretValue));
	}
}
