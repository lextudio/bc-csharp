namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * ASN.1 def for Diffie-Hellman key exchange KeySpecificInfo structure. See
 * RFC 2631, or X9.42, for further details.
 * <pre>
 *  KeySpecificInfo ::= SEQUENCE {
 *      algorithm OBJECT IDENTIFIER,
 *      counter OCTET STRING SIZE (4..4)
 *  }
 * </pre>
 */
public partial class KeySpecificInfo : Asn1Encodable {
	/*
	 * Return a KeySpecificInfo object from the passed in object.
	 *
	 * @param obj an object for conversion or a byte[].
	 * @return a KeySpecificInfo
	 */
	public static KeySpecificInfo GetInstance(object obj) {
		if (obj is KeySpecificInfo) {
			return (KeySpecificInfo)obj;
		}
		else if (obj != null) {
			return new KeySpecificInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static KeySpecificInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new KeySpecificInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static KeySpecificInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new KeySpecificInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private readonly DerObjectIdentifier algorithm;

	private readonly Asn1OctetString counter;

	private KeySpecificInfo(Asn1Sequence seq) {
		int count = seq.Count;
		if (count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.algorithm = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.counter = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	/*
	 * Base constructor.
	 *
	 * @param algorithm  algorithm identifier for the CEK.
	 * @param counter initial counter value for key derivation.
	 */
	public KeySpecificInfo(DerObjectIdentifier algorithm, Asn1OctetString counter) {
		if (algorithm == null) {
			throw new System.ArgumentNullException(null, "'algorithm' cannot be null");
		}
		if (counter == null) {
			throw new System.ArgumentNullException(null, "'counter' cannot be null");
		}
		this.algorithm = algorithm;
		this.counter = counter;
	}

	/*
	 * The object identifier for the CEK wrapping algorithm.
	 *
	 * @return CEK wrapping algorithm OID.
	 */
	public virtual DerObjectIdentifier Algorithm {
		get {
			return algorithm;
		}
	}

	/*
	 * The initial counter value for key derivation.
	 *
	 * @return initial counter value as a 4 byte octet string (big endian).
	 */
	public virtual Asn1OctetString Counter {
		get {
			return counter;
		}
	}

	/*
	 * Return an ASN.1 primitive representation of this object.
	 *
	 * @return a DERSequence containing the KeySpecificInfo values.
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(algorithm, counter);
	}
}
