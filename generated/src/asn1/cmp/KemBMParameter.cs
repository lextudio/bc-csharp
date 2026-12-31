namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///  KemBMParameter ::= SEQUENCE {
///      kdf              AlgorithmIdentifier{KEY-DERIVATION, {...}},
///      len              INTEGER (1..MAX),
///      mac              AlgorithmIdentifier{MAC-ALGORITHM, {...}}
///   }
/// </code>
/// </summary>
public partial class KemBMParameter : Asn1Encodable {
	private readonly AlgorithmIdentifier kdf;

	private readonly DerInteger len;

	private readonly AlgorithmIdentifier mac;

	private KemBMParameter(Asn1Sequence seq) {
		if (seq.Count != 3) {
			throw new System.ArgumentException("sequence size should 3");
		}
		kdf = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		len = DerInteger.GetInstance(seq.GetObjectAt(1));
		mac = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(2));
	}

	public KemBMParameter(AlgorithmIdentifier kdf, DerInteger len, AlgorithmIdentifier mac) {
		this.kdf = kdf;
		this.len = len;
		this.mac = mac;
	}

	public KemBMParameter(AlgorithmIdentifier kdf, long len, AlgorithmIdentifier mac) : this(kdf, DerInteger.ValueOf(len), mac) {
	}

	public static KemBMParameter GetInstance(object o) {
		if (o is KemBMParameter) {
			return (KemBMParameter)o;
		}
		if (o != null) {
			return new KemBMParameter(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier Kdf {
		get {
			return kdf;
		}
	}

	public virtual DerInteger Len {
		get {
			return len;
		}
	}

	public virtual AlgorithmIdentifier Mac {
		get {
			return mac;
		}
	}

	/// <summary>
	/// <code>
	///  KemBMParameter ::= SEQUENCE {
	///      kdf              AlgorithmIdentifier{KEY-DERIVATION, {...}},
	///      len              INTEGER (1..MAX),
	///      mac              AlgorithmIdentifier{MAC-ALGORITHM, {...}}
	///    }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(kdf);
		v.Add(len);
		v.Add(mac);
		return new DerSequence(v);
	}
}
