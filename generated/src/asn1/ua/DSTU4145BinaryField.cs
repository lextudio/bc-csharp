namespace Org.BouncyCastle.Asn1.UA;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class Dstu4145BinaryField : Asn1Encodable {
	private int m;

	private int k;

	private int j;

	private int l;

	private Dstu4145BinaryField(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		m = DerInteger.GetInstance(seq.GetObjectAt(0)).IntPositiveValueExact;
		if (seq.GetObjectAt(1) is DerInteger) {
			k = ((DerInteger)seq.GetObjectAt(1)).IntPositiveValueExact;
		}
		else if (seq.GetObjectAt(1) is Asn1Sequence) {
			Asn1Sequence coefs = Asn1Sequence.GetInstance(seq.GetObjectAt(1));
			if (coefs.Count != 3) {
				throw new System.ArgumentException("Bad sequence size: " + coefs.Count);
			}
			k = DerInteger.GetInstance(coefs.GetObjectAt(0)).IntPositiveValueExact;
			j = DerInteger.GetInstance(coefs.GetObjectAt(1)).IntPositiveValueExact;
			l = DerInteger.GetInstance(coefs.GetObjectAt(2)).IntPositiveValueExact;
		}
		else {
			throw new System.ArgumentException("object parse error");
		}
	}

	public Dstu4145BinaryField(int m, int k1, int k2, int k3) {
		this.m = m;
		this.k = k1;
		this.j = k2;
		this.l = k3;
	}

	public Dstu4145BinaryField(int m, int k) : this(m, k, 0, 0) {
	}

	public static Dstu4145BinaryField GetInstance(object obj) {
		if (obj is Dstu4145BinaryField) {
			return (Dstu4145BinaryField)obj;
		}
		if (obj != null) {
			return new Dstu4145BinaryField(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual int M {
		get {
			return m;
		}
	}

	public virtual int K1 {
		get {
			return k;
		}
	}

	public virtual int K2 {
		get {
			return j;
		}
	}

	public virtual int K3 {
		get {
			return l;
		}
	}

	/// <summary>
	/// BinaryField ::= SEQUENCE {
	/// M INTEGER,
	/// CHOICE {Trinomial,    Pentanomial}
	/// Trinomial::= INTEGER
	/// Pentanomial::= SEQUENCE {
	/// k INTEGER,
	/// j INTEGER,
	/// l INTEGER}
	/// </summary>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(DerInteger.ValueOf(m));
		if (j == 0) {
			v.Add(DerInteger.ValueOf(k));
		}
		else {
			Asn1EncodableVector coefs = new Asn1EncodableVector(3);
			coefs.Add(DerInteger.ValueOf(k));
			coefs.Add(DerInteger.ValueOf(j));
			coefs.Add(DerInteger.ValueOf(l));
			v.Add(new DerSequence(coefs));
		}
		return new DerSequence(v);
	}
}
