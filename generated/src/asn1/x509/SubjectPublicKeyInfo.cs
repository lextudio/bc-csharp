namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * The object that contains the public key stored in a certificate.
 * <p>
 * The getEncoded() method in the public keys in the JCE produces a DER
 * encoded one of these.
 */
public partial class SubjectPublicKeyInfo : Asn1Encodable {
	private AlgorithmIdentifier algId;

	private DerBitString keyData;

	public static SubjectPublicKeyInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static SubjectPublicKeyInfo GetInstance(object obj) {
		if (obj is SubjectPublicKeyInfo) {
			return (SubjectPublicKeyInfo)obj;
		}
		else if (obj != null) {
			return new SubjectPublicKeyInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public SubjectPublicKeyInfo(AlgorithmIdentifier algId, DerBitString publicKey) {
		this.keyData = publicKey;
		this.algId = algId;
	}

	public SubjectPublicKeyInfo(AlgorithmIdentifier algId, Asn1Encodable publicKey) {
		this.keyData = new DerBitString(publicKey);
		this.algId = algId;
	}

	public SubjectPublicKeyInfo(AlgorithmIdentifier algId, byte[] publicKey) {
		this.keyData = new DerBitString(publicKey);
		this.algId = algId;
	}

	/*
	@deprecated use SubjectPublicKeyInfo.getInstance()
	 */
	public SubjectPublicKeyInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		Enumeration<object> e = seq.GetObjects();
		this.algId = AlgorithmIdentifier.GetInstance(e.NextElement());
		this.keyData = DerBitString.GetInstance(e.NextElement());
	}

	public virtual AlgorithmIdentifier Algorithm {
		get {
			return algId;
		}
	}

	/*
	 * @deprecated use getAlgorithm()
	 * @return    alg ID.
	 */
	public virtual AlgorithmIdentifier AlgorithmID {
		get {
			return algId;
		}
	}

	/*
	 * for when the public key is an encoded object - if the bitstring
	 * can't be decoded this routine throws an IOException.
	 *
	 * @throws IOException - if the bit string doesn't represent a DER
	 * encoded object.
	 * @return the public key as an ASN.1 primitive.
	 */
	public virtual Asn1Object ParsePublicKey() {
		return Asn1Object.FromByteArray(keyData.GetOctets());
	}

	/*
	 * for when the public key is an encoded object - if the bitstring
	 * can't be decoded this routine throws an IOException.
	 *
	 * @throws IOException - if the bit string doesn't represent a DER
	 * encoded object.
	 * @deprecated use parsePublicKey
	 * @return the public key as an ASN.1 primitive.
	 */
	public virtual Asn1Object GetParsedPublicKey() {
		return Asn1Object.FromByteArray(keyData.GetOctets());
	}

	/*
	 * for when the public key is raw bits.
	 *
	 * @return the public key as the raw bit string...
	 */
	public virtual DerBitString PublicKey {
		get {
			return keyData;
		}
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <pre>
	 * SubjectPublicKeyInfo ::= SEQUENCE {
	 *                          algorithm AlgorithmIdentifier,
	 *                          publicKey BIT STRING }
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(algId, keyData);
	}
}
