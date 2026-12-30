namespace Org.BouncyCastle.Asn1.Oiw;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

public partial class ElGamalParameter : Asn1Encodable {
	internal DerInteger p;

	internal DerInteger g;

	public ElGamalParameter(BigInteger p, BigInteger g) {
		this.p = new DerInteger(p);
		this.g = new DerInteger(g);
	}

	private ElGamalParameter(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		p = DerInteger.GetInstance(seq.GetObjectAt(0));
		g = DerInteger.GetInstance(seq.GetObjectAt(1));
	}

	public static ElGamalParameter GetInstance(object o) {
		if (o is ElGamalParameter) {
			return (ElGamalParameter)o;
		}
		else if (o != null) {
			return new ElGamalParameter(Asn1Sequence.GetInstance(o));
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

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(p, g);
	}
}
