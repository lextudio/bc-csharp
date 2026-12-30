namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/*
 * ASN.1 def for Elliptic-Curve Field ID structure. See
 * X9.62, for further details.
 */
public partial class X9FieldID : Asn1Encodable, X9ObjectIdentifiers {
	private DerObjectIdentifier id;

	private Asn1Object parameters;

	/*
	 * Constructor for elliptic curves over prime fields
	 * <code>F<sub>2</sub></code>.
	 * @param primeP The prime <code>p</code> defining the prime field.
	 */
	public X9FieldID(BigInteger primeP) {
		this.id = X9ObjectIdentifiers.PrimeField;
		this.parameters = new DerInteger(primeP);
	}

	/*
	 * Constructor for elliptic curves over binary fields
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param m  The exponent <code>m</code> of
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param k1 The integer <code>k1</code> where <code>x<sup>m</sup> +
	 * x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 */
	public X9FieldID(int m, int k1) : this(m, k1, 0, 0) {
	}

	/*
	 * Constructor for elliptic curves over binary fields
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param m  The exponent <code>m</code> of
	 * <code>F<sub>2<sup>m</sup></sub></code>.
	 * @param k1 The integer <code>k1</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param k2 The integer <code>k2</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>.
	 * @param k3 The integer <code>k3</code> where <code>x<sup>m</sup> +
	 * x<sup>k3</sup> + x<sup>k2</sup> + x<sup>k1</sup> + 1</code>
	 * represents the reduction polynomial <code>f(z)</code>..
	 */
	public X9FieldID(int m, int k1, int k2, int k3) {
		this.id = X9ObjectIdentifiers.CharacteristicTwoField;
		Asn1EncodableVector fieldIdParams = new Asn1EncodableVector(3);
		fieldIdParams.Add(DerInteger.ValueOf(m));
		if (k2 == 0) {
			if (k3 != 0) {
				throw new System.ArgumentException("inconsistent k values");
			}
			fieldIdParams.Add(X9ObjectIdentifiers.TPBasis);
			fieldIdParams.Add(DerInteger.ValueOf(k1));
		}
		else {
			if (k2 <= k1 || k3 <= k2) {
				throw new System.ArgumentException("inconsistent k values");
			}
			fieldIdParams.Add(X9ObjectIdentifiers.PPBasis);
			Asn1EncodableVector pentanomialParams = new Asn1EncodableVector(3);
			pentanomialParams.Add(DerInteger.ValueOf(k1));
			pentanomialParams.Add(DerInteger.ValueOf(k2));
			pentanomialParams.Add(DerInteger.ValueOf(k3));
			fieldIdParams.Add(new DerSequence(pentanomialParams));
		}
		this.parameters = new DerSequence(fieldIdParams);
	}

	private X9FieldID(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.id = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		this.parameters = seq.GetObjectAt(1).ToAsn1Object();
	}

	public static X9FieldID GetInstance(object obj) {
		if (obj is X9FieldID) {
			return (X9FieldID)obj;
		}
		if (obj != null) {
			return new X9FieldID(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual DerObjectIdentifier Identifier {
		get {
			return id;
		}
	}

	public virtual Asn1Object Parameters {
		get {
			return parameters;
		}
	}

	/*
	 * Produce a DER encoding of the following structure.
	 * <pre>
	 *  FieldID ::= SEQUENCE {
	 *      fieldType       FIELD-ID.&amp;id({IOSet}),
	 *      parameters      FIELD-ID.&amp;Type({IOSet}{&#64;fieldType})
	 *  }
	 * </pre>
	 */
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(id, parameters);
	}
}
