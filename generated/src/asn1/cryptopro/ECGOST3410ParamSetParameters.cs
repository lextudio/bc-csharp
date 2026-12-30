namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class ECGost3410ParamSetParameters : Asn1Encodable {
	internal DerInteger p;

	internal DerInteger q;

	internal DerInteger a;

	internal DerInteger b;

	internal DerInteger x;

	internal DerInteger y;

	public static ECGost3410ParamSetParameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static ECGost3410ParamSetParameters GetInstance(object obj) {
		if (obj == null || obj is ECGost3410ParamSetParameters) {
			return (ECGost3410ParamSetParameters)obj;
		}
		if (obj is Asn1Sequence) {
			return new ECGost3410ParamSetParameters((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("Invalid GOST3410Parameter: " + obj.GetType().GetName());
	}

	public ECGost3410ParamSetParameters(BigInteger a, BigInteger b, BigInteger p, BigInteger q, int x, BigInteger y) {
		this.a = new DerInteger(a);
		this.b = new DerInteger(b);
		this.p = new DerInteger(p);
		this.q = new DerInteger(q);
		this.x = DerInteger.ValueOf(x);
		this.y = new DerInteger(y);
	}

	public ECGost3410ParamSetParameters(Asn1Sequence seq) {
		if (seq.Count != 6) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		a = DerInteger.GetInstance(seq.GetObjectAt(0));
		b = DerInteger.GetInstance(seq.GetObjectAt(1));
		p = DerInteger.GetInstance(seq.GetObjectAt(2));
		q = DerInteger.GetInstance(seq.GetObjectAt(3));
		x = DerInteger.GetInstance(seq.GetObjectAt(4));
		y = DerInteger.GetInstance(seq.GetObjectAt(5));
	}

	public virtual BigInteger P {
		get {
			return p.PositiveValue;
		}
	}

	public virtual BigInteger Q {
		get {
			return q.PositiveValue;
		}
	}

	public virtual BigInteger A {
		get {
			return a.PositiveValue;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(6);
		v.Add(a);
		v.Add(b);
		v.Add(p);
		v.Add(q);
		v.Add(x);
		v.Add(y);
		return new DerSequence(v);
	}
}
