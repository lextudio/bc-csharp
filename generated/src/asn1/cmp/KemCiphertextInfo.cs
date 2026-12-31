namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// <code>
///    KemCiphertextInfo ::= SEQUENCE {
///      kem              AlgorithmIdentifier{KEM-ALGORITHM, {...}},
///      ct               OCTET STRING
///    }
/// </code>
/// </summary>
public partial class KemCiphertextInfo : Asn1Encodable {
	private readonly AlgorithmIdentifier kem;

	private readonly Asn1OctetString ct;

	private KemCiphertextInfo(Asn1Sequence seq) {
		if (seq.Count != 2) {
			throw new System.ArgumentException("sequence size should 2");
		}
		kem = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(0));
		ct = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
	}

	public KemCiphertextInfo(AlgorithmIdentifier kem, Asn1OctetString ct) {
		this.kem = kem;
		this.ct = ct;
	}

	public static KemCiphertextInfo GetInstance(object o) {
		if (o is KemCiphertextInfo) {
			return (KemCiphertextInfo)o;
		}
		if (o != null) {
			return new KemCiphertextInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier Kem {
		get {
			return kem;
		}
	}

	public virtual Asn1OctetString Ct {
		get {
			return ct;
		}
	}

	/// <summary>
	/// <code>
	///    KemCiphertextInfo ::= SEQUENCE {
	///      kem              AlgorithmIdentifier{KEM-ALGORITHM, {...}},
	///      ct               OCTET STRING
	///    }
	/// </code>
	/// </summary>
	/// <returns>a basic ASN.1 object representation.</returns>
	public override Asn1Object ToAsn1Object() {
		return new DerSequence(kem, ct);
	}
}
