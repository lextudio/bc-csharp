namespace Org.BouncyCastle.Asn1.Cmp;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>
/// DHBMParameter ::= SEQUENCE {
/// owf                 AlgorithmIdentifier,
/// -- AlgId for a One-Way Function (SHA-1 recommended)
/// mac                 AlgorithmIdentifier
/// -- the MAC AlgId (e.g., DES-MAC, Triple-DES-MAC [PKCS11],
/// }   -- or HMAC [RFC2104, RFC2202])
/// </summary>
public partial class DhbmParameter : Asn1Encodable {
	private readonly AlgorithmIdentifier owf;

	private readonly AlgorithmIdentifier mac;

	private DhbmParameter(Asn1Sequence sequence) {
		if (sequence.Count != 2) {
			throw new System.ArgumentException("expecting sequence size of 2");
		}
		owf = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(0));
		mac = AlgorithmIdentifier.GetInstance(sequence.GetObjectAt(1));
	}

	public DhbmParameter(AlgorithmIdentifier owf, AlgorithmIdentifier mac) {
		this.owf = owf;
		this.mac = mac;
	}

	public static DhbmParameter GetInstance(object o) {
		if (o is DhbmParameter) {
			return (DhbmParameter)o;
		}
		if (o != null) {
			return new DhbmParameter(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual AlgorithmIdentifier Owf {
		get {
			return owf;
		}
	}

	public virtual AlgorithmIdentifier Mac {
		get {
			return mac;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return new DerSequence(owf, mac);
	}
}
