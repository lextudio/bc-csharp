namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-6.2.2">RFC 5652</a>:
 * Content encryption key delivery mechanisms.
 * <p>
 * <pre>
 * OriginatorPublicKey ::= SEQUENCE {
 *     algorithm AlgorithmIdentifier,
 *     publicKey BIT STRING
 * }
 * </pre>
 */
public partial class OriginatorPublicKey : Asn1Encodable {
	private AlgorithmIdentifier algorithm;

	private DerBitString publicKey;

	public OriginatorPublicKey(AlgorithmIdentifier algorithm, byte[] publicKey) {
		this.algorithm = algorithm;
		this.publicKey = new DerBitString(publicKey);
	}

	public OriginatorPublicKey(AlgorithmIdentifier algorithm, DerBitString publicKey) {
		this.algorithm = algorithm;
		this.publicKey = publicKey;
	}

	private OriginatorPublicKey(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("expected sequence size of 2");
		}
		algorithm = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		publicKey = (DerBitString)seq.GetObjectAt(1);
	}

	/*
	 * Return an OriginatorPublicKey object from a tagged object.
	 *
	 * @param obj the tagged object holding the object we want.
	 * @param explicit true if the object is meant to be explicitly
	 *              tagged false otherwise.
	 * @throws IllegalArgumentException if the object held by the
	 *          tagged object cannot be converted.
	 */
	public static OriginatorPublicKey GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return new OriginatorPublicKey(Asn1Sequence.GetInstance(obj, @explicit));
	}

	/*
	 * Return an OriginatorPublicKey object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link OriginatorPublicKey} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats with OriginatorPublicKey structure inside
	 * </ul>
	 *
	 * @param obj the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static OriginatorPublicKey GetInstance(object obj) {
		if (obj is OriginatorPublicKey) {
			return (OriginatorPublicKey)obj;
		}
		if (obj != null) {
			return new OriginatorPublicKey(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual AlgorithmIdentifier Algorithm {
		get {
			return algorithm;
		}
	}

	/*
	 * @deprecated Use {@link #getPublicKeyData()} instead.
	 */
	public virtual DerBitString PublicKey {
		get {
			return DerBitString.Convert(publicKey);
		}
	}

	public virtual DerBitString GetPublicKeyData() {
		return publicKey;
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(algorithm, publicKey);
	}
}
