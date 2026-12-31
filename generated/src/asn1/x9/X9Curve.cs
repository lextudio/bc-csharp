namespace Org.BouncyCastle.Asn1.X9;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerBitString = Org.BouncyCastle.Asn1.DerBitString;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using F2mCurve = Org.BouncyCastle.Math.EC.F2mCurve;
using FpCurve = Org.BouncyCastle.Math.EC.FpCurve;

/// <summary>
/// ASN.1 def for Elliptic-Curve Curve structure. See
/// X9.62, for further details.
/// </summary>
public partial class X9Curve : Asn1Encodable, IX9ObjectIdentifiers {
	private ECCurve curve;

	private byte[] seed;

	private DerObjectIdentifier fieldIdentifier = null;

	public X9Curve(ECCurve curve) : this(curve, null) {
	}

	public X9Curve(ECCurve curve, byte[] seed) {
		this.curve = curve;
		this.seed = Arrays.Clone(seed);
		SetFieldIdentifier();
	}

	public X9Curve(X9FieldID fieldID, BigInteger order, BigInteger cofactor, Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		fieldIdentifier = fieldID.Identifier;
		if (fieldIdentifier.Equals(IX9ObjectIdentifiers.PrimeField)) {
			BigInteger p = ((DerInteger)fieldID.Parameters).Value;
			BigInteger A = new BigInteger(1, Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
			BigInteger B = new BigInteger(1, Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets());
			curve = new FpCurve(p, A, B, order, cofactor);
		}
		else if (fieldIdentifier.Equals(IX9ObjectIdentifiers.CharacteristicTwoField)) {
			// Characteristic two field
			Asn1Sequence parameters = Asn1Sequence.GetInstance(fieldID.Parameters);
			int m = ((DerInteger)parameters.GetObjectAt(0)).IntValueExact;
			DerObjectIdentifier representation = (DerObjectIdentifier)parameters.GetObjectAt(1);
			int k1 = 0;
			int k2 = 0;
			int k3 = 0;
			if (representation.Equals(IX9ObjectIdentifiers.TPBasis)) {
				// Trinomial basis representation
				k1 = DerInteger.GetInstance(parameters.GetObjectAt(2)).IntValueExact;
			}
			else if (representation.Equals(IX9ObjectIdentifiers.PPBasis)) {
				// Pentanomial basis representation
				Asn1Sequence pentanomial = Asn1Sequence.GetInstance(parameters.GetObjectAt(2));
				k1 = DerInteger.GetInstance(pentanomial.GetObjectAt(0)).IntValueExact;
				k2 = DerInteger.GetInstance(pentanomial.GetObjectAt(1)).IntValueExact;
				k3 = DerInteger.GetInstance(pentanomial.GetObjectAt(2)).IntValueExact;
			}
			else {
				throw new System.ArgumentException("This type of EC basis is not implemented");
			}
			BigInteger A = new BigInteger(1, Asn1OctetString.GetInstance(seq.GetObjectAt(0)).GetOctets());
			BigInteger B = new BigInteger(1, Asn1OctetString.GetInstance(seq.GetObjectAt(1)).GetOctets());
			curve = new F2mCurve(m, k1, k2, k3, A, B, order, cofactor);
		}
		else {
			throw new System.ArgumentException("This type of ECCurve is not implemented");
		}
		if (seq.Count == 3) {
			seed = DerBitString.GetInstance(seq.GetObjectAt(2)).Bytes;
		}
	}

	private void SetFieldIdentifier() {
		if (ECAlgorithms.IsFpCurve(curve)) {
			fieldIdentifier = IX9ObjectIdentifiers.PrimeField;
		}
		else if (ECAlgorithms.IsF2mCurve(curve)) {
			fieldIdentifier = IX9ObjectIdentifiers.CharacteristicTwoField;
		}
		else {
			throw new System.ArgumentException("This type of ECCurve is not implemented");
		}
	}

	public virtual ECCurve Curve {
		get {
			return curve;
		}
	}

	public virtual byte[] Seed {
		get {
			return Arrays.Clone(seed);
		}
	}

	public virtual bool HasSeed() {
		return seed != null;
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	///  Curve ::= SEQUENCE {
	///      a               FieldElement,
	///      b               FieldElement,
	///      seed            BIT STRING      OPTIONAL
	///  }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		if (fieldIdentifier.Equals(IX9ObjectIdentifiers.PrimeField)) {
			v.Add((new X9FieldElement(curve.A)).ToAsn1Object());
			v.Add((new X9FieldElement(curve.B)).ToAsn1Object());
		}
		else if (fieldIdentifier.Equals(IX9ObjectIdentifiers.CharacteristicTwoField)) {
			v.Add((new X9FieldElement(curve.A)).ToAsn1Object());
			v.Add((new X9FieldElement(curve.B)).ToAsn1Object());
		}
		if (seed != null) {
			v.Add(new DerBitString(seed));
		}
		return new DerSequence(v);
	}
}
