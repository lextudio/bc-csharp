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

/// <summary>
/// ASN.1 def for Elliptic-Curve Field ID structure. See
/// X9.62, for further details.
/// </summary>
public partial class X9FieldID : Asn1Encodable, IX9ObjectIdentifiers {
	private DerObjectIdentifier id;

	private Asn1Object parameters;

	/// <summary>
	/// Constructor for elliptic curves over prime fields
	/// <c>F2</c>.
	/// </summary>
	/// <param name="primeP">The prime <c>p</c> defining the prime field.</param>
	public X9FieldID(BigInteger primeP) {
		this.id = IX9ObjectIdentifiers.PrimeField;
		this.parameters = new DerInteger(primeP);
	}

	/// <summary>
	/// Constructor for elliptic curves over binary fields
	/// <c>F2m</c>.
	/// </summary>
	/// <param name="m">
	/// The exponent <c>m</c> of
	/// <c>F2m</c>.
	/// </param>
	/// <param name="k1">
	/// The integer <c>k1</c> where <c>xm +
	/// xk1 + 1</c>
	/// represents the reduction polynomial <c>f(z)</c>.
	/// </param>
	public X9FieldID(int m, int k1) : this(m, k1, 0, 0) {
	}

	/// <summary>
	/// Constructor for elliptic curves over binary fields
	/// <c>F2m</c>.
	/// </summary>
	/// <param name="m">
	/// The exponent <c>m</c> of
	/// <c>F2m</c>.
	/// </param>
	/// <param name="k1">
	/// The integer <c>k1</c> where <c>xm +
	/// xk3 + xk2 + xk1 + 1</c>
	/// represents the reduction polynomial <c>f(z)</c>.
	/// </param>
	/// <param name="k2">
	/// The integer <c>k2</c> where <c>xm +
	/// xk3 + xk2 + xk1 + 1</c>
	/// represents the reduction polynomial <c>f(z)</c>.
	/// </param>
	/// <param name="k3">
	/// The integer <c>k3</c> where <c>xm +
	/// xk3 + xk2 + xk1 + 1</c>
	/// represents the reduction polynomial <c>f(z)</c>..
	/// </param>
	public X9FieldID(int m, int k1, int k2, int k3) {
		this.id = IX9ObjectIdentifiers.CharacteristicTwoField;
		Asn1EncodableVector fieldIdParams = new Asn1EncodableVector(3);
		fieldIdParams.Add(DerInteger.ValueOf(m));
		if (k2 == 0) {
			if (k3 != 0) {
				throw new System.ArgumentException("inconsistent k values");
			}
			fieldIdParams.Add(IX9ObjectIdentifiers.TPBasis);
			fieldIdParams.Add(DerInteger.ValueOf(k1));
		}
		else {
			if (k2 <= k1 || k3 <= k2) {
				throw new System.ArgumentException("inconsistent k values");
			}
			fieldIdParams.Add(IX9ObjectIdentifiers.PPBasis);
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

	/// <summary>Produce a DER encoding of the following structure.</summary>
	/// <remarks>
	/// <code>
	///  FieldID ::= SEQUENCE {
	///      fieldType       FIELD-ID.&amp;id({IOSet}),
	///      parameters      FIELD-ID.&amp;Type({IOSet}{&#64;fieldType})
	///  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(id, parameters);
	}
}
