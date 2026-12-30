namespace Org.BouncyCastle.Asn1.Cms.Ecc;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;
using OriginatorPublicKey = Org.BouncyCastle.Asn1.Cms.OriginatorPublicKey;

/*
 * <a href="https://tools.ietf.org/html/rfc5753">RFC 5753/3278</a>: MQVuserKeyingMaterial object.
 * <pre>
 * MQVuserKeyingMaterial ::= SEQUENCE {
 *   ephemeralPublicKey OriginatorPublicKey,
 *   addedukm [0] EXPLICIT UserKeyingMaterial OPTIONAL  }
 * </pre>
 */
public partial class MQVuserKeyingMaterial : Asn1Encodable {
	private OriginatorPublicKey ephemeralPublicKey;

	private Asn1OctetString addedukm;

	public MQVuserKeyingMaterial(OriginatorPublicKey ephemeralPublicKey, Asn1OctetString addedukm) {
		if (ephemeralPublicKey == null) {
			throw new System.ArgumentException("Ephemeral public key cannot be null");
		}
		this.ephemeralPublicKey = ephemeralPublicKey;
		this.addedukm = addedukm;
	}

	private MQVuserKeyingMaterial(Asn1Sequence seq) {
		if (seq.Count != 1 && seq.Count != 2) {
			throw new System.ArgumentException("Sequence has incorrect number of elements");
		}
		this.ephemeralPublicKey = OriginatorPublicKey.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			this.addedukm = Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.CONTEXT_SPECIFIC, 0), true);
		}
	}

	/*
	 * Return an MQVuserKeyingMaterial object from a tagged object.
	 *
	 * @param obj      the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *                 tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *                                  tagged object cannot be converted.
	 */
	public static MQVuserKeyingMaterial GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/*
	 * Return an MQVuserKeyingMaterial object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link MQVuserKeyingMaterial} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence ASN1Sequence} with MQVuserKeyingMaterial inside it.
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static MQVuserKeyingMaterial GetInstance(object obj) {
		if (obj is MQVuserKeyingMaterial) {
			return (MQVuserKeyingMaterial)obj;
		}
		else if (obj != null) {
			return new MQVuserKeyingMaterial(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual OriginatorPublicKey EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}

	public virtual Asn1OctetString AddedUkm {
		get {
			return addedukm;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(ephemeralPublicKey);
		if (addedukm != null) {
			v.Add(new DerTaggedObject(true, 0, addedukm));
		}
		return new DerSequence(v);
	}
}
