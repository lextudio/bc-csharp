namespace Org.BouncyCastle.Pqc.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///  ParSet              ::= SEQUENCE {
///      T               INTEGER
///      h               SEQUENCE OF INTEGER
///      w               SEQUENCE OF INTEGER
///      K               SEQUENCE OF INTEGER
///  }
/// </code>
/// </summary>
public partial class ParSet : Asn1Encodable {
	private int t;

	private int[] h;

	private int[] w;

	private int[] k;

	private static int CheckBigIntegerInIntRangeAndPositive(Asn1Encodable e) {
		DerInteger i = (DerInteger)e;
		int value = i.IntValueExact;
		if (value <= 0) {
			throw new System.ArgumentException("BigInteger not in Range: " + value);
		}
		return value;
	}

	private ParSet(Asn1Sequence seq) {
		if (seq.Count != 4) {
			throw new System.ArgumentException("sie of seqOfParams = " + seq.Count);
		}
		t = CheckBigIntegerInIntRangeAndPositive(seq.GetObjectAt(0));
		Asn1Sequence seqOfPSh = (Asn1Sequence)seq.GetObjectAt(1);
		Asn1Sequence seqOfPSw = (Asn1Sequence)seq.GetObjectAt(2);
		Asn1Sequence seqOfPSK = (Asn1Sequence)seq.GetObjectAt(3);
		if ((seqOfPSh.Count != t) || (seqOfPSw.Count != t) || (seqOfPSK.Count != t)) {
			throw new System.ArgumentException("invalid size of sequences");
		}
		h = new int[seqOfPSh.Count];
		w = new int[seqOfPSw.Count];
		k = new int[seqOfPSK.Count];
		for (int i = 0; i < t; i++) {
			h[i] = CheckBigIntegerInIntRangeAndPositive(seqOfPSh.GetObjectAt(i));
			w[i] = CheckBigIntegerInIntRangeAndPositive(seqOfPSw.GetObjectAt(i));
			k[i] = CheckBigIntegerInIntRangeAndPositive(seqOfPSK.GetObjectAt(i));
		}
	}

	public ParSet(int t, int[] h, int[] w, int[] k) {
		this.t = t;
		this.h = h;
		this.w = w;
		this.k = k;
	}

	public static ParSet GetInstance(object o) {
		if (o is ParSet) {
			return (ParSet)o;
		}
		else if (o != null) {
			return new ParSet(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual int T {
		get {
			return t;
		}
	}

	public virtual int[] H {
		get {
			return Arrays.Clone(h);
		}
	}

	public virtual int[] W {
		get {
			return Arrays.Clone(w);
		}
	}

	public virtual int[] K {
		get {
			return Arrays.Clone(k);
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector seqOfPSh = new Asn1EncodableVector();
		Asn1EncodableVector seqOfPSw = new Asn1EncodableVector();
		Asn1EncodableVector seqOfPSK = new Asn1EncodableVector();
		for (int i = 0; i < h.Length; i++) {
			seqOfPSh.Add(DerInteger.ValueOf(h[i]));
			seqOfPSw.Add(DerInteger.ValueOf(w[i]));
			seqOfPSK.Add(DerInteger.ValueOf(k[i]));
		}
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(DerInteger.ValueOf(t));
		v.Add(new DerSequence(seqOfPSh));
		v.Add(new DerSequence(seqOfPSw));
		v.Add(new DerSequence(seqOfPSK));
		return new DerSequence(v);
	}
}
