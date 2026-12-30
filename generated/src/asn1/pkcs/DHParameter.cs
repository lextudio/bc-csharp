namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class DHParameter : Asn1Encodable {
	internal DerInteger p;

	internal DerInteger g;

	internal DerInteger l;

	public DHParameter(BigInteger p, BigInteger g, int l) {
		this.p = new DerInteger(p);
		this.g = new DerInteger(g);
		if (l != 0) {
			this.l = DerInteger.ValueOf(l);
		}
		else {
			this.l = null;
		}
	}

	private DHParameter(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		p = DerInteger.GetInstance(seq.GetObjectAt(0));
		g = DerInteger.GetInstance(seq.GetObjectAt(1));
		if (seq.Count > 2) {
			l = DerInteger.GetInstance(seq.GetObjectAt(2));
		}
		else {
			l = null;
		}
	}

	public static DHParameter GetInstance(object obj) {
		if (obj is DHParameter) {
			return (DHParameter)obj;
		}
		if (obj != null) {
			return new DHParameter(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public virtual BigInteger P {
		get {
			return p.PositiveValue;
		}
	}

	public virtual BigInteger G {
		get {
			return g.PositiveValue;
		}
	}

	public virtual BigInteger L {
		get {
			if (l == null) {
				return null;
			}
			return l.PositiveValue;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(p);
		v.Add(g);
		if (this.L != null) {
			v.Add(l);
		}
		return new DerSequence(v);
	}
}
