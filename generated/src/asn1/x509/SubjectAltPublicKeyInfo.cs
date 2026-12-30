namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * X.509 Section 9.8.2.
 * <br/>
 * This public-key certificate extension, when present, shall contain the subject's alternative public key information
 * <pre>
 * subjectAltPublicKeyInfo EXTENSION ::= {
 *      SYNTAX SubjectAltPublicKeyInfo
 *      IDENTIFIED BY id-ce-subjectAltPublicKeyInfo }
 *
 * SubjectAltPublicKeyInfo ::= SEQUENCE {
 *     algorithm AlgorithmIdentifier{{SupportedAlgorithms}},
 *     subjectAltPublicKey BIT STRING }
 * </pre>
 * The SubjectAltPublicKeyInfo data type has the following components:
 * <ul>
 * <li>the algorithm subcomponent, which shall hold the algorithm that this public key is an instance of</li>
 * <li>the subjectAltPublicKey subcomponent, which shall hold the alternative public key</li>
 * </ul>
 * This extension may be flagged as critical or as non-critical.
 * <br/>
 * NOTE – It is recommended that it be flagged as non-critical. Flagging it as critical would require relying parties to understand this
 * extension and the alternative public-key algorithm.
 */
public partial class SubjectAltPublicKeyInfo : Asn1Encodable {
	private AlgorithmIdentifier algorithm;

	private DerBitString subjectAltPublicKey;

	public static SubjectAltPublicKeyInfo GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static SubjectAltPublicKeyInfo GetInstance(object obj) {
		if (obj is SubjectAltPublicKeyInfo) {
			return (SubjectAltPublicKeyInfo)obj;
		}
		else if (obj != null) {
			return new SubjectAltPublicKeyInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static SubjectAltPublicKeyInfo FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		return GetInstance(Extensions.GetExtensionParsedValue(extensions_, Extension.subjectAltPublicKeyInfo));
	}

	private SubjectAltPublicKeyInfo(Asn1Sequence s) {
		if (s.Count != 2) {
			throw new System.ArgumentException("extension should contain only 2 elements");
		}
		algorithm = AlgorithmIdentifier.GetInstance(s.GetObjectAt(0));
		subjectAltPublicKey = DerBitString.GetInstance(s.GetObjectAt(1));
	}

	public SubjectAltPublicKeyInfo(AlgorithmIdentifier algorithm, DerBitString subjectAltPublicKey) {
		this.algorithm = algorithm;
		this.subjectAltPublicKey = subjectAltPublicKey;
	}

	public SubjectAltPublicKeyInfo(SubjectPublicKeyInfo subjectPublicKeyInfo) {
		this.algorithm = subjectPublicKeyInfo.Algorithm;
		this.subjectAltPublicKey = subjectPublicKeyInfo.PublicKey;
	}

	public virtual AlgorithmIdentifier Algorithm {
		get {
			return algorithm;
		}
	}

	public virtual DerBitString SubjectAltPublicKey {
		get {
			return subjectAltPublicKey;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(algorithm, subjectAltPublicKey);
	}
}
