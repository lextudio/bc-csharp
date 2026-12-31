namespace Org.BouncyCastle.Asn1.UA;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using ECAlgorithms = Org.BouncyCastle.Math.EC.ECAlgorithms;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECDomainParameters = Org.BouncyCastle.Crypto.Parameters.ECDomainParameters;
using IPolynomialExtensionField = Org.BouncyCastle.Math.Field.IPolynomialExtensionField;

public partial class Dstu4145ECBinary : Asn1Encodable {
	internal BigInteger version = BigInteger.ValueOf(0);

	internal Dstu4145BinaryField f;

	internal DerInteger a;

	internal Asn1OctetString b;

	internal DerInteger n;

	internal Asn1OctetString bp;

	public Dstu4145ECBinary(ECDomainParameters @params) {
		ECCurve curve = @params.Curve;
		if (!ECAlgorithms.IsF2mCurve(curve)) {
			throw new System.ArgumentException("only binary domain is possible");
		}
		// We always use big-endian in parameter encoding
		IPolynomialExtensionField @field = (IPolynomialExtensionField)curve.Field;
		int[] exponents = @field.MinimalPolynomial.ExponentsPresent;
		if (exponents.Length == 3) {
			f = new Dstu4145BinaryField(exponents[2], exponents[1]);
		}
		else if (exponents.Length == 5) {
			f = new Dstu4145BinaryField(exponents[4], exponents[1], exponents[2], exponents[3]);
		}
		else {
			throw new System.ArgumentException("curve must have a trinomial or pentanomial basis");
		}
		a = new DerInteger(curve.A.ToBigInteger());
		b = new DerOctetString(curve.B.Encoded);
		n = new DerInteger(@params.N);
		bp = new DerOctetString(Dstu4145PointEncoder.EncodePoint(@params.G));
	}

	private Dstu4145ECBinary(Asn1Sequence seq) {
		int index = 0;
		if (seq.GetObjectAt(index) is Asn1TaggedObject) {
			Asn1TaggedObject taggedVersion = (Asn1TaggedObject)seq.GetObjectAt(index);
			if (taggedVersion.IsExplicit && 0 == taggedVersion.TagNo) {
				version = DerInteger.GetInstance(taggedVersion.GetLoadedObject()).Value;
				index++;
			}
			else {
				throw new System.ArgumentException("object parse error");
			}
		}
		f = Dstu4145BinaryField.GetInstance(seq.GetObjectAt(index));
		index++;
		a = DerInteger.GetInstance(seq.GetObjectAt(index));
		index++;
		b = Asn1OctetString.GetInstance(seq.GetObjectAt(index));
		index++;
		n = DerInteger.GetInstance(seq.GetObjectAt(index));
		index++;
		bp = Asn1OctetString.GetInstance(seq.GetObjectAt(index));
		index++;
		if (index != seq.Count) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
	}

	public static Dstu4145ECBinary GetInstance(object obj) {
		if (obj is Dstu4145ECBinary) {
			return (Dstu4145ECBinary)obj;
		}
		if (obj != null) {
			return new Dstu4145ECBinary(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual Dstu4145BinaryField Field {
		get {
			return f;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.DerInteger A {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(a.Value);
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString B {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(b.GetOctets()));
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.DerInteger N {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToInteger(n.Value);
		}
	}

	public virtual byte[] G {
		get {
			return Arrays.Clone(bp.GetOctets());
		}
	}

	/// <summary>
	/// ECBinary  ::= SEQUENCE {
	/// version          [0] EXPLICIT INTEGER    DEFAULT 0,
	/// f     BinaryField,
	/// a    INTEGER (0..1),
	/// b    OCTET STRING,
	/// n    INTEGER,
	/// bp    OCTET STRING}
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		if (0 != version.CompareTo(BigInteger.ValueOf(0))) {
			v.Add(new DerTaggedObject(true, 0, new DerInteger(version)));
		}
		v.Add(f);
		v.Add(a);
		v.Add(b);
		v.Add(n);
		v.Add(bp);
		return new DerSequence(v);
	}
}
