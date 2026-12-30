namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Null = Org.BouncyCastle.Asn1.Asn1Null;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class AlgorithmIdentifier : Asn1Encodable {
	public static AlgorithmIdentifier GetInstance(object obj) {
		if (obj is AlgorithmIdentifier) {
			return (AlgorithmIdentifier)obj;
		}
		else if (obj != null) {
			return new AlgorithmIdentifier(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public static AlgorithmIdentifier GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new AlgorithmIdentifier(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
	}

	public static AlgorithmIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) {
		return new AlgorithmIdentifier(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
	}

	private DerObjectIdentifier algorithm;

	private Asn1Encodable parameters;

	public AlgorithmIdentifier(DerObjectIdentifier algorithm) {
		this.algorithm = algorithm;
	}

	public AlgorithmIdentifier(DerObjectIdentifier algorithm, Asn1Encodable parameters) {
		this.algorithm = algorithm;
		this.parameters = parameters;
	}

	private AlgorithmIdentifier(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		algorithm = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count == 2) {
			parameters = seq.GetObjectAt(1);
		}
		else {
			parameters = null;
		}
	}

	public virtual DerObjectIdentifier Algorithm {
		get {
			return algorithm;
		}
	}

	public virtual Asn1Encodable Parameters {
		get {
			return parameters;
		}
	}

	/*
	 * Return true if two algorithm identifiers name the same algorithm carrying the same
	 * parameters, counting an absent parameters field and an explicit {@code NULL} as the same
	 * thing - both say "this algorithm takes no parameters", they simply say it differently.
	 * <p>
	 * The two encodings are both in wide use for the SHA-2 digests, and
	 * <a href="https://www.rfc-editor.org/rfc/rfc5754#section-2">RFC 5754 sec. 2</a> requires a
	 * receiver to take either: <em>"Implementations MUST accept SHA2 AlgorithmIdentifiers with
	 * absent parameters. Implementations MUST accept SHA2 AlgorithmIdentifiers with NULL
	 * parameters."</em> - while requiring that they be <em>generated</em> with the parameters
	 * absent. {@link #equals(Object)} compares the encodings and so separates them, which is right
	 * for a map key but wrong for deciding whether a peer named the algorithm we expected.
	 * <p>
	 * Note this only equates absent with {@code NULL}; an identifier carrying an actual parameter
	 * structure is never equivalent to one carrying none.
	 *
	 * @param a an algorithm identifier, may be null.
	 * @param b an algorithm identifier, may be null.
	 * @return true if the two name the same algorithm with the same parameters.
	 */
	public static bool AreEquivalent(AlgorithmIdentifier a, AlgorithmIdentifier b) {
		if (a == b) {
			return true;
		}
		if (a == null || b == null) {
			return false;
		}
		if (!a.Algorithm.Equals(b.Algorithm)) {
			return false;
		}
		Asn1Encodable pa = a.Parameters;
		Asn1Encodable pb = b.Parameters;
		if (IsAbsentOrNull(pa)) {
			return IsAbsentOrNull(pb);
		}
		return pa.Equals(pb);
	}

	private static bool IsAbsentOrNull(Asn1Encodable parameters) {
		return parameters == null || parameters is Asn1Null;
	}

	/*
	 * Produce an object suitable for an ASN1OutputStream.
	 * <pre>
	 *      AlgorithmIdentifier ::= SEQUENCE {
	 *                            algorithm OBJECT IDENTIFIER,
	 *                            parameters ANY DEFINED BY algorithm OPTIONAL }
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(algorithm);
		if (parameters != null) {
			v.Add(parameters);
		}
		return new DerSequence(v);
	}
}
