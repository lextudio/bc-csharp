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

public partial class Gost3410ParamSetParameters : Asn1Encodable {
	internal int keySize;

	internal DerInteger p;

	internal DerInteger q;

	internal DerInteger a;

	public static Gost3410ParamSetParameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static Gost3410ParamSetParameters GetInstance(object obj) {
		if (obj == null || obj is Gost3410ParamSetParameters) {
			return (Gost3410ParamSetParameters)obj;
		}
		if (obj is Asn1Sequence) {
			return new Gost3410ParamSetParameters((Asn1Sequence)obj);
		}
		throw new System.ArgumentException("Invalid GOST3410Parameter: " + obj.GetType().GetName());
	}

	public Gost3410ParamSetParameters(int keySize, BigInteger p, BigInteger q, BigInteger a) {
		this.keySize = keySize;
		this.p = new DerInteger(p);
		this.q = new DerInteger(q);
		this.a = new DerInteger(a);
	}

	public Gost3410ParamSetParameters(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		keySize = DerInteger.GetInstance(seq.GetObjectAt(0)).IntValueExact;
		p = DerInteger.GetInstance(seq.GetObjectAt(1));
		q = DerInteger.GetInstance(seq.GetObjectAt(2));
		a = DerInteger.GetInstance(seq.GetObjectAt(3));
	}

	/// <remarks>Deprecated. use getKeySize</remarks>
	public virtual int LKeySize {
		get {
			return keySize;
		}
	}

	public virtual int KeySize {
		get {
			return keySize;
		}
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
		Asn1EncodableVector v = new Asn1EncodableVector(4);
		v.Add(DerInteger.ValueOf(keySize));
		v.Add(p);
		v.Add(q);
		v.Add(a);
		return new DerSequence(v);
	}
}
